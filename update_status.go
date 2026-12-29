package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var errUpdateState = errors.New("Не удалось проверить состояние обновления. Проверьте накопитель /opt и повторите попытку.")

type updateState struct {
	Unavailable bool   `json:"unavailable,omitempty"`
	Installed   string `json:"installed"`
	Checked     bool   `json:"checked"`
	Available   string `json:"available,omitempty"`
	ID          string `json:"id,omitempty"`
	Installing  bool   `json:"installing"`
	Target      string `json:"target,omitempty"`
	Result      string `json:"result,omitempty"`
	Error       string `json:"error,omitempty"`
}

type panelUpdates interface {
	Check(context.Context, string) error
	Start(string, string) error
	State(string) updateState
	Busy() bool
}

type panelUpdater struct {
	system       updateSystem
	home         routerProfile
	launch       func(*os.File, updateRequest) error
	expires      time.Time
	id, revision string
	offer        *releaseOffer
}

// All in-memory offers belong to one panel and are accessed under its
// operation lock. Only the bounded result survives a service restart.
func newPanelUpdater(home routerProfile) *panelUpdater {
	return &panelUpdater{system: newUpdateSystem(), launch: launchUpdate, home: routerProfile{
		Address: home.Address, Prefix: home.Prefix, Bridge: home.Bridge}}
}

func (u *panelUpdater) Check(ctx context.Context, revision string) error {
	status := u.system.status()
	if status.Unavailable {
		return errUpdateState
	}
	if status.Installing {
		return errUpdateBusy
	}
	u.offer, u.expires = nil, time.Time{}
	if !u.system.localPackage(ctx) {
		return errUpdateLocal
	}
	offer, err := u.system.client.Check(ctx, u.system.arch)
	if err != nil {
		return err
	}
	u.offer, u.id, u.revision = offer, randomToken(), revision
	u.expires = time.Now().Add(10 * time.Minute)
	return nil
}

func (u *panelUpdater) State(revision string) updateState {
	// A full snapshot can invalidate a confirmation even if an external
	// change is later reversed. Progress polls carry no dashboard revision.
	if revision != "" && revision != u.revision {
		u.offer, u.expires = nil, time.Time{}
	}
	s := u.system.status()
	// A manual rollback can leave a valid success record for a different build.
	if s.Result == "updated" && s.Target != packageVersion {
		s = updateState{}
	}
	s.Installed = packageVersion
	if !s.Unavailable && !s.Installing && revision == u.revision && time.Now().Before(u.expires) {
		s = updateState{Installed: packageVersion, Checked: true}
		if u.offer != nil {
			s.Available, s.ID = u.offer.Version, u.id
		}
	}
	return s
}

func (u *panelUpdater) Busy() bool { return u.system.status().Installing }

func (u *panelUpdater) Start(id, revision string) error {
	if u.offer == nil || id == "" || id != u.id || revision != u.revision || !time.Now().Before(u.expires) {
		return errUpdateOffer
	}
	lock, err := u.system.openDir(true)
	if err != nil {
		return errUpdateState
	}
	defer lock.Close()
	if err := tryUpdateLock(lock, syscall.LOCK_EX); err != nil {
		return err
	}
	req := updateRequest{Offer: *u.offer, Home: u.home}
	u.offer, u.expires = nil, time.Time{}
	if _, err := u.system.record(); err != nil && !os.IsNotExist(err) && err != errUpdateInterrupted {
		return errUpdateLaunch
	}
	if u.system.save(req.Offer.Version, "installing", nil) != nil {
		return errUpdateLaunch
	}
	if err := u.launch(lock, req); err != nil {
		_ = u.system.save(req.Offer.Version, "failed", errUpdateLaunch)
		return errUpdateLaunch
	}
	return nil
}

func (s updateSystem) dir() string { return filepath.Join(s.root, "var/blanc-xkeen-update") }

func (s updateSystem) openDir(create bool) (*os.File, error) {
	for _, path := range []string{s.root, filepath.Join(s.root, "var")} {
		if !trustedDir(path, false) {
			if _, err := os.Lstat(path); err != nil {
				return nil, err
			}
			return nil, errUpdateState
		}
	}
	dir := s.dir()
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	if _, err := os.Lstat(dir); err != nil {
		return nil, err
	}
	if !trustedDir(dir, true) {
		return nil, errUpdateLaunch
	}
	// Repeat the parent sync on a later attempt if the first one failed.
	if create && s.syncDir(filepath.Dir(dir)) != nil {
		return nil, errUpdateLaunch
	}
	return os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

type updateRecord struct {
	Target string `json:"target"`
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
}

var updateErrors = map[string]error{
	"local": errUpdateLocal, "disk": errUpdateSpace, "start": errUpdateLaunch,
	"backup": errUpdateBackup, "install": errUpdateInstall, "health": errUpdateHealth,
	"invalid": errReleaseInvalid, "signature": errReleaseSignature, "save": errReleaseSave,
	"download": errReleaseUnavailable, "limit": errReleaseRateLimit, "home": errHome,
	"interrupted": errUpdateInterrupted, "backup-busy": errUpdateBackupBusy,
}

func (s updateSystem) save(target, result string, failure error) error {
	r := updateRecord{Target: target, Result: result}
	if failure != nil {
		r.Reason = "interrupted"
		for code, e := range updateErrors {
			if failure == e {
				r.Reason = code
				break
			}
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(s.dir(), "status.json"), data, 0600); err != nil {
		return err
	}
	return s.syncDir(s.dir())
}

func (s updateSystem) record() (updateRecord, error) {
	var r updateRecord
	path := filepath.Join(s.dir(), "status.json")
	data, err := readUpdateFile(path, 1024)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r) != nil {
		return updateRecord{}, errUpdateInterrupted
	}
	version, revision, _ := strings.Cut(r.Target, "-")
	n, ok := releaseNumber(revision)
	if _, err := releaseTriplet(version); err != nil || !ok || n == 0 {
		return updateRecord{}, errUpdateInterrupted
	}
	return r, nil
}

// The directory lock, never a timestamp or a PID, distinguishes an active
// install from an interrupted one. Merely observing an interruption does
// not retry opkg, restore a backup or write anything to disk.
func (s updateSystem) status() updateState {
	lock, err := s.openDir(false)
	if os.IsNotExist(err) {
		return updateState{}
	}
	if err != nil {
		return updateState{Unavailable: true, Error: errUpdateState.Error()}
	}
	defer lock.Close()
	err = tryUpdateLock(lock, syscall.LOCK_SH)
	if err != nil && err != errUpdateBusy {
		return updateState{Unavailable: true, Error: errUpdateState.Error()}
	}
	busy := err == errUpdateBusy
	r, err := s.record()
	if busy {
		return updateState{Installing: true, Target: r.Target}
	}
	if os.IsNotExist(err) {
		return updateState{}
	}
	if err == nil && r.Result == "updated" {
		return updateState{Result: "updated", Target: r.Target}
	}
	failure := errUpdateInterrupted
	if err == nil && r.Result == "failed" && updateErrors[r.Reason] != nil {
		failure = updateErrors[r.Reason]
	}
	return updateState{Result: "failed", Target: r.Target, Error: failure.Error()}
}

func (s updateSystem) worker(lock *os.File, req updateRequest) error {
	dir, err := s.openDir(false)
	if err != nil {
		return errUpdateLaunch
	}
	defer dir.Close()
	a, e1 := lock.Stat()
	b, e2 := dir.Stat()
	// The lock must already be held through the inherited open file
	// description. Never turn a stale marker into a new installation.
	if e1 != nil || e2 != nil || !os.SameFile(a, b) ||
		tryUpdateLock(dir, syscall.LOCK_SH) != errUpdateBusy ||
		tryUpdateLock(lock, syscall.LOCK_EX) != nil {
		return errUpdateLaunch
	}
	r, err := s.record()
	if err != nil || r.Result != "installing" || r.Target != req.Offer.Version {
		return errUpdateLaunch
	}
	if err := s.upgrade(lock, req); err != nil {
		_ = s.save(r.Target, "failed", err)
		return err
	}
	return s.save(r.Target, "updated", nil)
}

func tryUpdateLock(f *os.File, mode int) error {
	switch syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB) {
	case nil:
		return nil
	case syscall.EWOULDBLOCK:
		return errUpdateBusy
	default:
		return errUpdateState
	}
}
