package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	errUpdateOffer       = errors.New("Предложение устарело. Повторите проверку обновлений.")
	errUpdateBusy        = errors.New("Идёт обновление панели. Дождитесь завершения установки.")
	errUpdateLaunch      = errors.New("Не удалось запустить установку обновления.")
	errUpdateInterrupted = errors.New("Обновление прервано. Проверьте версию и состояние панели.")
	errUpdateLocal       = errors.New("Не удалось подтвердить версию и архитектуру пакета в Entware.")
	errUpdateSpace       = errors.New("Проверьте свободное место на /opt. Установка отменена.")
	errUpdateInstall     = errors.New("Ошибка установки через opkg. Проверьте состояние пакета по SSH.")
	errUpdateHealth      = errors.New("Не удалось подтвердить запуск новой версии. Проверьте панель по SSH.")
)

type updateSystem struct {
	root, arch    string
	client        releaseClient
	run           func(context.Context, string, ...string) (string, error)
	install       func(*os.File, string) error
	syncDir       func(string) error
	space         func(string) (int64, error)
	home          func(context.Context) (routerProfile, []routerInterface, error)
	https         func(context.Context, string, string) bool
	healthTimeout time.Duration
}

type updateRequest struct {
	Offer releaseOffer
	Home  routerProfile
}

const (
	opkgBinary   = "/opt/bin/opkg"
	panelService = "/opt/etc/init.d/S96blanc-xkeen"
)

var updateEnv = []string{
	"PATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin",
	"SSL_CERT_FILE=/opt/etc/ssl/cert.pem", "HOME=/",
}

func newUpdateSystem() updateSystem {
	return updateSystem{root: "/opt", arch: entwareArch(runtime.GOARCH), client: newReleaseClient(),
		run: runUpdateCommand, install: installPackage, space: updateSpace, syncDir: syncUpdateDir, home: newGuard().discovery().home,
		https: panelHTTPS, healthTimeout: 60 * time.Second}
}

func trustedProgram(name string) bool {
	for dir := filepath.Dir(name); dir != "/"; dir = filepath.Dir(dir) {
		if !trustedDir(dir, false) {
			return false
		}
	}
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0122 == 0100 &&
		info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func runUpdateCommand(ctx context.Context, name string, args ...string) (string, error) {
	if !trustedProgram(name) {
		return "", errUpdateLocal
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = updateEnv
	cmd.WaitDelay = time.Second
	out := guardOutput{limit: 4096}
	cmd.Stdout = &out
	err := cmd.Run()
	return out.text.String(), err
}

func updateSpace(root string) (int64, error) {
	var st syscall.Statfs_t
	err := syscall.Statfs(root, &st)
	return int64(st.Bavail) * int64(st.Bsize), err
}

func (s updateSystem) enoughSpace(need int64) bool {
	available, err := s.space(s.root)
	return err == nil && available >= need+(2<<20)
}

func (s updateSystem) installed(ctx context.Context, version string) bool {
	out, err := s.run(ctx, opkgBinary, "list-installed", "blanc-xkeen")
	return err == nil && strings.TrimSuffix(out, "\n") == "blanc-xkeen - "+version
}

// Match install.sh: a Keenetic-specific _kn entry must have the same base
// architecture as the binary and cannot stand in for the base entry.
func (s updateSystem) localPackage(ctx context.Context) bool {
	out, err := s.run(ctx, opkgBinary, "print-architecture")
	if err != nil || !supportedReleaseArch(s.arch) {
		return false
	}
	base := false
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || f[0] != "arch" {
			return false
		}
		if _, err := strconv.ParseUint(f[2], 10, 31); err != nil {
			return false
		}
		switch f[1] {
		case "all", "noarch", s.arch + "_kn":
		case s.arch:
			base = true
		default:
			return false
		}
	}
	if !base || !s.installed(ctx, packageVersion) {
		return false
	}
	ca, err := s.run(ctx, opkgBinary, "list-installed", "ca-bundle")
	f := strings.Fields(ca)
	return err == nil && len(f) == 3 && f[0] == "ca-bundle" && f[1] == "-"
}

func panelHTTPS(ctx context.Context, root, host string) bool {
	return probePanelHTTPS(ctx, root, host, nil)
}

func probePanelHTTPS(ctx context.Context, root, host string, dial func(context.Context, string, string) (net.Conn, error)) bool {
	dir := filepath.Join(root, "etc/blanc-xkeen")
	if !trustedDir(filepath.Join(root, "etc"), false) || !trustedDir(dir, true) {
		return false
	}
	cert, err := readUpdateFile(filepath.Join(dir, "cert.pem"), 16<<10)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(cert) {
		return false
	}
	transport := &http.Transport{DialContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	client := http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Type") == "text/html; charset=utf-8" &&
		resp.Header.Get("Cache-Control") == "no-store"
}

func (s updateSystem) healthy(home routerProfile) bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.healthTimeout)
	defer cancel()
	for {
		if _, err := s.run(ctx, panelService, "status"); err == nil && s.https(ctx, s.root, home.host()) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

func safeUpdateDir(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err) || trustedDir(path, true)
}

// Keep the previous recovery copy until its replacement is complete. A
// power loss between renames leaves the old copy intact under "previous".
func (s updateSystem) publishBackup(staged string) error {
	dir := s.dir()
	if s.syncDir(filepath.Join(staged, "state")) != nil || s.syncDir(staged) != nil {
		return errUpdateBackup
	}
	backup, previous := filepath.Join(dir, "backup"), filepath.Join(dir, "previous")
	if !safeUpdateDir(backup) || !safeUpdateDir(previous) {
		return errUpdateBackup
	}
	if trustedDir(backup, true) {
		if os.RemoveAll(previous) != nil || os.Rename(backup, previous) != nil || s.syncDir(dir) != nil {
			return errUpdateBackup
		}
	}
	if os.Rename(staged, backup) != nil {
		_ = os.Rename(previous, backup)
		return errUpdateBackup
	}
	// The rename crosses two directories. Preserve the old copy until
	// both sides have been synchronized successfully.
	if s.syncDir(dir) != nil || s.syncDir(filepath.Dir(staged)) != nil {
		return errUpdateBackup
	}
	return os.RemoveAll(previous)
}

// Re-read the staged bytes after backup and local checks. Authentication
// of the download alone cannot detect a damaged file on the USB volume.
func savedReleaseMatches(path string, offer releaseOffer) bool {
	f, size, err := updateFile(path, offer.Size)
	if err != nil {
		return false
	}
	defer f.Close()
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, offer.Size+1))
	return err == nil && size == offer.Size && n == offer.Size && hex.EncodeToString(digest.Sum(nil)) == offer.Digest
}

func (s updateSystem) upgrade(lock *os.File, req updateRequest) error {
	o := req.Offer
	if _, err := o.identity(); err != nil || o.Arch != s.arch {
		return errReleaseInvalid
	}
	if !s.client.signed(o) {
		return errReleaseSignature
	}
	ctx := context.Background()
	if !s.localPackage(ctx) {
		return errUpdateLocal
	}
	if !s.enoughSpace(2 * o.Size) {
		return errUpdateSpace
	}

	dir := s.dir()
	work := filepath.Join(dir, "work")
	if !safeUpdateDir(work) || os.RemoveAll(work) != nil || os.Mkdir(work, 0700) != nil {
		return errReleaseSave
	}
	defer os.RemoveAll(work)
	path, err := s.client.Download(ctx, o, work)
	if err != nil {
		return err
	}
	f, _, err := updateFile(path, maxReleasePackage)
	if err != nil {
		return errReleaseSave
	}
	size, err := checkUpdatePackage(f, o.Version, o.Arch)
	f.Close()
	if err != nil {
		return errReleaseInvalid
	}

	staged := filepath.Join(work, "backup")
	if !s.enoughSpace(o.Size + size) {
		return errUpdateSpace
	}
	if os.Mkdir(staged, 0700) != nil {
		return errUpdateBackup
	}
	if err := backupPanel(s.root, staged, s.arch); err != nil {
		return err
	}
	// The backup, download and opkg's temporary extraction coexist on /opt.
	if !s.enoughSpace(o.Size + size) {
		return errUpdateSpace
	}
	home, _, err := s.home(ctx)
	if err != nil || home.Address != req.Home.Address || home.Prefix != req.Home.Prefix || home.Bridge != req.Home.Bridge {
		return errHome
	}
	if !s.installed(ctx, packageVersion) {
		return errUpdateLocal
	}
	if !savedReleaseMatches(path, o) {
		return errReleaseSignature
	}
	if s.publishBackup(staged) != nil {
		return errUpdateBackup
	}
	if err := s.install(lock, path); err != nil {
		return errUpdateInstall
	}
	if !s.installed(ctx, o.Version) || !s.healthy(home) {
		return errUpdateHealth
	}
	return nil
}
