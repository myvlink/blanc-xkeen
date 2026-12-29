package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const verifierPrefix = "v1$pbkdf2-sha256$600000$"

var errPanelAccess = errors.New("Не удалось проверить данные доступа к панели.")

// Exactly one is present. A setup code never doubles as a login token.
type panelAccess struct {
	password, setupCode string
}

func decodeCredential(value string, size int) ([]byte, bool) {
	encoding := base64.RawURLEncoding.Strict()
	if len(value) != encoding.EncodedLen(size) {
		return nil, false
	}
	data, err := encoding.DecodeString(value)
	return data, err == nil && len(data) == size
}

func parseVerifier(record string) (salt, key []byte, ok bool) {
	// Only this exact version and cost are supported. Never derive a work
	// factor from the file.
	value, found := strings.CutPrefix(record, verifierPrefix)
	if !found {
		return nil, nil, false
	}
	s, k, _ := strings.Cut(value, "$")
	salt, validSalt := decodeCredential(s, 16)
	key, validKey := decodeCredential(k, 32)
	return salt, key, validSalt && validKey
}

func passwordKey(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, 600000, 32)
}

func passwordVerifier(password string) (string, error) {
	var salt [16]byte
	rand.Read(salt[:])
	key, err := passwordKey(password, salt[:])
	if err != nil {
		return "", err
	}
	return verifierPrefix + base64.RawURLEncoding.EncodeToString(salt[:]) + "$" + base64.RawURLEncoding.EncodeToString(key), nil
}

func matchesPassword(record, input string) bool {
	if record == "" || len(input) > 128*utf8.UTFMax {
		return false
	}
	if _, legacy := decodeCredential(record, 24); legacy {
		return subtle.ConstantTimeCompare([]byte(input), []byte(record)) == 1
	}
	salt, key, ok := parseVerifier(record)
	if !ok {
		return false
	}
	got, err := passwordKey(input, salt)
	return err == nil && subtle.ConstantTimeCompare(key, got) == 1
}

func readCredential(path string, upgrade bool) (string, error) {
	// The same bounded, owner-only, no-follow checks used for backups also
	// reject hard links, devices and FIFOs before reading any data.
	f, size, err := updateFile(path, 128)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode()&0600 != 0600 {
		return "", errPanelAccess
	}
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(data)) != size {
		return "", errPanelAccess
	}
	value := strings.TrimSuffix(string(data), "\n")
	if info.Mode() != 0600 {
		// Older releases repaired an overly readable legacy password at boot.
		_, legacy := decodeCredential(value, 24)
		if !upgrade || !legacy || info.Mode()&^0044 != 0600 || f.Chmod(0600) != nil {
			return "", errPanelAccess
		}
	}
	return value, nil
}

func loadPanelAccess(dir string, initialize bool) (panelAccess, error) {
	if !trustedDir(dir, true) {
		return panelAccess{}, errPanelAccess
	}
	password, err := readCredential(filepath.Join(dir, "password"), initialize)
	if err == nil {
		_, legacy := decodeCredential(password, 24)
		if _, _, valid := parseVerifier(password); !legacy && !valid {
			return panelAccess{}, errPanelAccess
		}
		// The committed password always wins, even if cleanup was interrupted.
		return panelAccess{password: password}, nil
	}
	if !os.IsNotExist(err) {
		return panelAccess{}, errPanelAccess
	}
	path := filepath.Join(dir, "setup-code")
	code, err := readCredential(path, false)
	if initialize && os.IsNotExist(err) {
		code = randomToken()
		err = atomicWrite(path, []byte(code+"\n"), 0600)
	}
	if _, ok := decodeCredential(code, 24); err != nil || !ok {
		return panelAccess{}, errPanelAccess
	}
	return panelAccess{setupCode: code}, nil
}

func (old panelAccess) save(dir, verifier string) error {
	// Share the state-directory lock with the guard and backup. Re-read after
	// the expensive derivation so a changed file cannot be silently replaced.
	lock, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errPanelAccess
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errPanelAccess
	}
	if current, err := loadPanelAccess(dir, false); err != nil || current != old {
		return errPanelAccess
	}
	if err := atomicWrite(filepath.Join(dir, "password"), []byte(verifier+"\n"), 0600); err != nil {
		return err
	}
	// The rename is the commit point. Cleanup failure cannot undo it or
	// turn a used code back into an active credential.
	if lock.Sync() == nil && old.setupCode != "" {
		_ = os.Remove(filepath.Join(dir, "setup-code"))
		_ = lock.Sync()
	}
	return nil
}

func validNewPassword(password string) bool {
	n := utf8.RuneCountInString(password)
	return n >= 15 && n <= 128 && strings.TrimSpace(password) != "" && strings.IndexFunc(password, unicode.IsControl) < 0
}

// The caller holds checking. A password change additionally holds operation;
// neither lock is acquired while holding auth.
func (p *panel) verifyOwner(w http.ResponseWriter, addr netip.Addr, path, proof string) bool {
	now := time.Now()
	attempt := p.failed[addr]
	if !now.Before(attempt.until) {
		attempt = failures{until: now.Add(time.Minute)}
	}
	if attempt.count >= 5 {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "Слишком много попыток. Повторите через минуту.")
		return false
	}
	var ok bool
	if path == "/api/setup" {
		ok = p.setupCode != "" && subtle.ConstantTimeCompare([]byte(p.setupCode), []byte(proof)) == 1
	} else {
		ok = matchesPassword(p.password, proof)
	}
	if ok {
		delete(p.failed, addr)
		return true
	}
	attempt.count++
	p.failed[addr] = attempt
	switch path {
	case "/api/setup":
		fail(w, 403, "Неверный код настройки. Проверьте код в Entware.")
	case "/api/password":
		fail(w, 403, "Неверный текущий пароль панели.")
	default:
		fail(w, 401, "Неверный пароль панели. Проверьте его и повторите вход.")
	}
	return false
}

func (p *panel) changePassword(w http.ResponseWriter, addr netip.Addr, path string, cmd *command, cookie *http.Cookie) {
	if p.closing {
		fail(w, 503, "Панель завершает работу.")
		return
	}
	if p.updates.Busy() {
		fail(w, 423, errUpdateBusy.Error())
		return
	}
	if p.probeSnapshot().Running {
		fail(w, 423, "Идёт проверка локаций. Остановите её или дождитесь завершения.")
		return
	}
	if !p.checking.TryLock() {
		fail(w, 423, "Панель проверяет данные доступа. Повторите попытку.")
		return
	}
	defer p.checking.Unlock()
	if !validNewPassword(cmd.newPassword) {
		fail(w, 422, "Введите от 15 до 128 символов без управляющих знаков. Пароль не может состоять только из пробелов.")
		return
	}
	if cmd.newPassword != cmd.confirmPassword {
		fail(w, 422, "Пароли не совпадают.")
		return
	}
	if !p.verifyOwner(w, addr, path, cmd.Password) {
		return
	}
	if cmd.Password == cmd.newPassword {
		fail(w, 422, "Придумайте другой пароль для панели.")
		return
	}
	verifier, err := passwordVerifier(cmd.newPassword)
	p.auth.Lock()
	if path == "/api/password" && !time.Now().Before(p.sessions[cookie.Value]) {
		p.auth.Unlock()
		fail(w, 401, "Войдите в панель заново.")
		return
	}
	if err != nil || p.panelAccess.save(p.config.StateDir, verifier) != nil {
		p.auth.Unlock()
		fail(w, 503, "Не удалось сохранить пароль. Проверьте файлы доступа и свободное место на роутере.")
		return
	}
	p.panelAccess = panelAccess{password: verifier}
	clear(p.sessions)
	clear(p.failed)
	p.auth.Unlock()
	clearCookie(w, cookie)
}
