package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const outboundFile = "04_outbounds.json"

type protection interface {
	Snapshot() (GuardStatus, routerProfile)
	SetFor(bool, routerProfile) error
	SetBootFor(bool, routerProfile) error
	Ensure() error
	EnsureFor(routerProfile) error
}

type protectionSnapshot struct {
	Guard   GuardStatus   `json:"guard"`
	Profile routerProfile `json:"profile"`
}

type ConfigManager struct {
	expected      *protectionSnapshot
	Guard         protection
	Dir, StateDir string
	Test          func(dir string) error
	Restart       func() error
}

func newConfigManager(guard *Guard) *ConfigManager {
	return &ConfigManager{
		Guard:    guard,
		Dir:      "/opt/etc/xray/configs",
		StateDir: "/opt/etc/blanc-xkeen",
		Test: func(dir string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/opt/sbin/xray", "run", "-test", "-confdir", dir)
			cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET=/opt/etc/xray/dat")
			return cmd.Run()
		},
		Restart: restartXKeen,
	}
}

func stableNewXray(before, after, confirmed []string) bool {
	return len(after) == 1 && slices.Equal(after, confirmed) && !slices.Contains(before, after[0])
}

func runRestart(cmd *exec.Cmd) error {
	// The init script can be waiting for a worker that would otherwise
	// continue into rollback. Only cancel this group while the script runs:
	// after a successful start its background service must stay alive.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// A negative PID must name a single process group, never -1 or 0.
		if cmd.Process.Pid <= 1 {
			return os.ErrProcessDone
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			return err
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	return cmd.Run()
}

func restartXKeen() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pids := func() ([]string, error) {
		raw, err := exec.CommandContext(ctx, "/opt/bin/pidof", "xray").Output()
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
			return nil, nil // no matching process
		}
		return strings.Fields(string(raw)), err
	}
	before, err := pids()
	if err != nil {
		return err
	}
	if err := runRestart(exec.CommandContext(ctx, "/opt/etc/init.d/S05xkeen", "restart")); err != nil {
		return err
	}
	var last []string
	for range 6 {
		now, err := pids()
		if err != nil {
			return err
		}
		if stableNewXray(before, last, now) {
			return nil
		}
		last = now
		time.Sleep(time.Second)
	}
	return errors.New("Не удалось подтвердить запуск Xray")
}

// Blank out Xray comments so decoder byte offsets still point into the original file.
func maskComments(src []byte) []byte {
	data := bytes.Clone(src)
	quoted := false
	for i := 0; i < len(data); i++ {
		if data[i] == '"' {
			quoted = !quoted
		} else if quoted {
			if data[i] == '\\' {
				i++
			}
		} else if data[i] == '#' || bytes.HasPrefix(data[i:], []byte("//")) {
			for ; i < len(data) && data[i] != '\n'; i++ {
				data[i] = ' '
			}
		} else if bytes.HasPrefix(data[i:], []byte("/*")) {
			n := bytes.Index(data[i+2:], []byte("*/"))
			if n < 0 {
				return nil
			}
			for end := i + n + 4; i < end; i++ {
				data[i] = ' '
			}
			i--
		}
	}
	return data
}

type configField struct {
	name  string // Original spelling matters for case-sensitive RCI identifiers.
	raw   json.RawMessage
	start int
}

func (f configField) text() string {
	var value string
	_ = json.Unmarshal(f.raw, &value)
	return value
}

// Read only the current level. A duplicate key would make the target ambiguous.
func configFields(data []byte) map[string]configField {
	if !json.Valid(data) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, _ := d.Token(); t != json.Delim('{') {
		return nil
	}
	fields := make(map[string]configField)
	for d.More() {
		key, _ := d.Token()
		name := strings.ToLower(key.(string))
		var raw json.RawMessage
		if _, exists := fields[name]; exists || d.Decode(&raw) != nil {
			return nil
		}
		fields[name] = configField{name: key.(string), raw: raw, start: int(d.InputOffset()) - len(raw)}
	}
	return fields
}

func activeOutbound(data []byte) (configField, error) {
	invalid := errors.New("В 04_outbounds.json нужен один активный выход vless-reality с протоколом VLESS")
	list := configFields(maskComments(data))["outbounds"]
	d := json.NewDecoder(bytes.NewReader(list.raw))
	var target configField
	if t, _ := d.Token(); t != json.Delim('[') {
		return target, invalid
	}
	for d.More() {
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return configField{}, invalid
		}
		fields := configFields(raw)
		if fields == nil {
			return configField{}, invalid
		}
		if fields["tag"].text() != "vless-reality" {
			continue
		}
		if target.raw != nil || fields["protocol"].text() != "vless" {
			return configField{}, invalid
		}
		target = configField{raw: raw, start: list.start + int(d.InputOffset()) - len(raw)}
	}
	if target.raw == nil {
		return target, invalid
	}
	return target, nil
}

type configSnapshot struct {
	data []byte
	info os.FileInfo
}

var errConfigChanged = errors.New("Конфигурация изменилась. Проверьте её и повторите выбор.")

func readConfig(path string) (configSnapshot, error) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode().IsRegular() {
		if data, err := os.ReadFile(path); err == nil {
			return configSnapshot{data, info}, nil
		}
	}
	return configSnapshot{}, errors.New("Не удалось прочитать конфигурацию Xray")
}

func (s configSnapshot) matches(path string) bool {
	cur, err := readConfig(path)
	return err == nil && os.SameFile(s.info, cur.info) && s.info.Mode() == cur.info.Mode() && bytes.Equal(s.data, cur.data)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	_, err := replaceFile(path, data, mode, nil)
	return err
}

// Stage on the destination filesystem. Never put a second *.json in Xray's confdir.
func replaceFile(path string, data []byte, mode os.FileMode, expected *configSnapshot) (configSnapshot, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".blanc-*")
	if err != nil {
		return configSnapshot{}, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	info, statErr := f.Stat()
	if err = errors.Join(err, statErr, f.Close()); err != nil {
		return configSnapshot{}, err
	}
	if expected != nil && !expected.matches(path) {
		return configSnapshot{}, errConfigChanged
	}
	return configSnapshot{data, info}, os.Rename(f.Name(), path)
}

func (m *ConfigManager) Current() (json.RawMessage, error) {
	cur, err := readConfig(filepath.Join(m.Dir, outboundFile))
	if err != nil {
		return nil, err
	}
	out, err := activeOutbound(cur.data)
	return out.raw, err
}

// The name binds a byte-for-byte backup to exactly the revision it can undo.
// A failed second switch never overwrites the last successful switch's backup.
func (m *ConfigManager) backupPath(data []byte) string {
	return filepath.Join(m.StateDir, fmt.Sprintf("04_outbounds-%x.bak", sha256.Sum256(data)))
}

func (m *ConfigManager) HasBackup() bool {
	cur, err := readConfig(filepath.Join(m.Dir, outboundFile))
	if err != nil {
		return false
	}
	info, err := os.Lstat(m.backupPath(cur.data))
	return err == nil && info.Mode().IsRegular()
}

var errGuardUnsafe = errors.New("Защита Kill Switch не подтверждена. Проверьте её перед переключением.")

// Pin the intent seen by this request without changing the shared manager.
// Ensure is intentionally a no-op if the marker disappears during validation.
func (m ConfigManager) forChange(expected protectionSnapshot) (*ConfigManager, error) {
	st := expected.Guard
	m.expected = &expected
	if st.Error != "" || st.BootError != "" || st.BootEnabled != st.BootActive || st.Enabled != st.Active || !m.ensureExpected() {
		return nil, errGuardUnsafe
	}
	return &m, nil
}

func (m *ConfigManager) ensureExpected() bool {
	if m.expected == nil {
		return m.Guard.Ensure() == nil
	}
	return !m.expected.Guard.Enabled || m.Guard.EnsureFor(m.expected.Profile) == nil
}

func (m *ConfigManager) guardReady() bool {
	if !m.ensureExpected() {
		return false
	}
	if m.expected == nil {
		return true
	}
	// Xray validation and restart can outlast a change to the router.
	// Even an inactive guard must not allow a different Home or policy.
	st, profile := m.Guard.Snapshot()
	return st == m.expected.Guard && profile == m.expected.Profile
}

// Distinguish a working Xray from a guard failure. A failed post-check
// must not cause an extra, potentially unprotected restart.
func (m *ConfigManager) guardedRestart() (started bool, guardErr error) {
	if !m.guardReady() {
		return false, errGuardUnsafe
	}
	started = m.Restart() == nil
	if !m.guardReady() {
		return started, errors.New("После перезапуска не удалось подтвердить защиту Kill Switch. Проверьте XKeen и защиту.")
	}
	return started, nil
}

func (m *ConfigManager) Apply(out json.RawMessage) error {
	fields := configFields(out)
	if fields["tag"].text() != "vless-reality" || fields["protocol"].text() != "vless" {
		return errors.New("Неверные параметры выхода VLESS")
	}
	cur, err := readConfig(filepath.Join(m.Dir, outboundFile))
	if err != nil {
		return err
	}
	old, err := activeOutbound(cur.data)
	if err != nil {
		return err
	}
	next := bytes.Join([][]byte{cur.data[:old.start], bytes.TrimSpace(out), cur.data[old.start+len(old.raw):]}, nil)
	return m.install(cur, next, false)
}

func (m *ConfigManager) Restore() error {
	cur, err := readConfig(filepath.Join(m.Dir, outboundFile))
	if err != nil {
		return err
	}
	backup, err := readConfig(m.backupPath(cur.data))
	if err != nil {
		return errors.New("Для текущей конфигурации нет резервной копии")
	}
	live, err := activeOutbound(cur.data)
	if err != nil {
		return err
	}
	saved, err := activeOutbound(backup.data)
	if err != nil || !bytes.Equal(cur.data[:live.start], backup.data[:saved.start]) ||
		!bytes.Equal(cur.data[live.start+len(live.raw):], backup.data[saved.start+len(saved.raw):]) {
		return errors.New("Резервная копия не соответствует текущей конфигурации")
	}
	return m.install(cur, backup.data, true)
}

func (m *ConfigManager) install(cur configSnapshot, next []byte, restoring bool) error {
	if bytes.Equal(cur.data, next) {
		return nil
	}
	dir, err := os.MkdirTemp(m.StateDir, ".check-*")
	if err != nil {
		return errors.New("Не удалось создать каталог проверки")
	}
	defer os.RemoveAll(dir)
	if os.CopyFS(dir, os.DirFS(m.Dir)) != nil || atomicWrite(filepath.Join(dir, outboundFile), next, 0600) != nil {
		return errors.New("Не удалось подготовить копию конфигурации Xray")
	}
	if m.Test(dir) != nil {
		return errors.New("Xray отклонил конфигурацию. Настройки не изменены.")
	}

	path := filepath.Join(m.Dir, outboundFile)
	backup := m.backupPath(next)
	if err := atomicWrite(backup, cur.data, 0600); err != nil {
		return errors.New("Не удалось сохранить резервную копию")
	}
	applied, err := replaceFile(path, next, 0600, &cur)
	if err != nil {
		os.Remove(backup)
		if errors.Is(err, errConfigChanged) {
			return errConfigChanged
		}
		return errors.New("Не удалось заменить конфигурацию Xray")
	}
	started, guardErr := m.guardedRestart()
	if started {
		if !applied.matches(path) {
			return errConfigChanged
		}
		os.Remove(m.backupPath(cur.data))
		if restoring {
			os.Remove(backup)
		}
		return guardErr
	}

	restored, err := replaceFile(path, cur.data, cur.info.Mode().Perm(), &applied)
	if err != nil {
		return errors.New("Перезапуск и откат не удались. Резервная копия сохранена. Проверьте XKeen.")
	}
	if guardErr != nil {
		os.Remove(backup)
		return fmt.Errorf("Прежний файл восстановлен. %w", guardErr)
	}
	recovered, guardErr := m.guardedRestart()
	if !restored.matches(path) {
		return fmt.Errorf("%w Резервная копия сохранена.", errConfigChanged)
	}
	if guardErr != nil {
		return fmt.Errorf("Прежний файл восстановлен. %w", guardErr)
	}
	if !recovered {
		return errors.New("Прежний файл восстановлен, но Xray не запустился. Проверьте XKeen.")
	}
	os.Remove(backup)
	return errors.New("Xray не запустился с новой конфигурацией. Прежняя восстановлена.")
}
