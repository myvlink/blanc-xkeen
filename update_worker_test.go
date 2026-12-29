package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type workerFixture struct {
	t                        *testing.T
	u                        *panelUpdater
	f                        *releaseFixture
	arch, installed, ca      string
	installs, probes         int
	failCommand              string
	noHome, noTLS, noUpgrade bool
}

func (w *workerFixture) sign(data []byte) {
	f := w.f
	f.ipk = data
	f.digest = fmt.Sprintf("%x", sha256.Sum256(data))
	f.asset["digest"] = "sha256:" + f.digest
	f.asset["size"] = len(data)
	f.manifest = []byte(f.digest + "  " + f.name + "\n")
	f.signature = ed25519.Sign(f.private, f.manifest)
}

func testUpdater(t *testing.T) *workerFixture {
	t.Helper()
	w := &workerFixture{t: t, u: newPanelUpdater(testLAN()), f: testRelease(t, fixtureABI),
		arch:      "arch all 100\narch aarch64-3.10 150\narch aarch64-3.10_kn 200\n",
		installed: "blanc-xkeen - " + packageVersion + "\n", ca: "ca-bundle - 2025.01-1\n"}
	w.sign(fixtureIPK(t, fixtureABI, fixtureFiles(fixtureABI), nil))
	sys := &w.u.system
	sys.root = updateTree(t, fixtureABI)
	sys.arch = fixtureABI
	sys.client = w.f.client
	sys.run = w.run
	sys.install = func(_ *os.File, path string) error {
		_, err := w.run(context.Background(), "/opt/bin/opkg", "install", path)
		return err
	}
	sys.space = func(string) (int64, error) { return 512 << 20, nil }
	sys.home = func(context.Context) (routerProfile, []routerInterface, error) {
		h := testLAN()
		if w.noHome {
			h.Bridge = "br9"
		}
		return h, nil, nil
	}
	sys.https = func(_ context.Context, root, host string) bool {
		if root != sys.root || host != "192.168.1.1:9443" {
			t.Fatalf("unexpected HTTPS target %s %s", root, host)
		}
		w.probes++
		return !w.noTLS
	}
	sys.healthTimeout = 25 * time.Millisecond
	w.u.launch = func(*os.File, updateRequest) error { t.Fatal("unexpected launch"); return nil }
	return w
}

func (w *workerFixture) run(ctx context.Context, exe string, args ...string) (string, error) {
	w.t.Helper()
	const opkg = "/opt/bin/opkg"
	joined := strings.Join(args, " ")
	if len(args) == 2 && args[0] == "install" && exe == opkg {
		if ctx.Done() != nil {
			w.t.Fatal("install tied to a deadline")
		}
		w.installs++
		data, err := os.ReadFile(args[1])
		if err != nil || !bytes.Equal(data, w.f.ipk) || filepath.Base(args[1]) != w.f.name {
			w.t.Fatal("wrong install file")
		}
		backup := filepath.Join(w.dir(), "backup")
		checkConfigFile(w.t, filepath.Join(backup, "state/password"), "data-password")
		if _, err := os.Stat(filepath.Join(backup, "rollback.ipk")); err != nil {
			w.t.Fatal("missing backup before opkg", err)
		}
		if w.failCommand == "install" {
			return "", errors.New("private opkg details")
		}
		if !w.noUpgrade {
			w.installed = "blanc-xkeen - " + fixtureNext + "\n"
		}
		return "", nil
	}
	if w.failCommand == joined {
		return "private command output", errors.New("private details")
	}
	switch exe + " " + joined {
	case opkg + " print-architecture":
		return w.arch, nil
	case opkg + " list-installed blanc-xkeen":
		return w.installed, nil
	case opkg + " list-installed ca-bundle":
		return w.ca, nil
	case "/opt/etc/init.d/S96blanc-xkeen status":
		return "running", nil
	}
	w.t.Fatal("unexpected command", exe, args)
	return "", nil
}

func (w *workerFixture) dir() string { return filepath.Join(w.u.system.root, "var/blanc-xkeen-update") }

func (w *workerFixture) request() updateRequest {
	w.t.Helper()
	return updateRequest{Offer: w.f.check(fixtureABI), Home: testLAN()}
}

func TestUpdateCheckVerifiesLocalPackageAndABI(t *testing.T) {
	for name, setup := range map[string]func(*workerFixture){
		"missing base":         func(w *workerFixture) { w.arch = "arch all 1\narch aarch64-3.10_kn 2\n" },
		"ambiguous":            func(w *workerFixture) { w.arch += "arch mips-3.4 200\n" },
		"mismatch":             func(w *workerFixture) { w.arch = "arch mipsel-3.4 100\n" },
		"invalid syntax":       func(w *workerFixture) { w.arch += "arch all -1\n" },
		"different executable": func(w *workerFixture) { w.u.system.arch = "mips-3.4" },
		"other revision":       func(w *workerFixture) { w.installed = "blanc-xkeen - " + packageVersion + "0\n" },
		"two installed":        func(w *workerFixture) { w.installed += w.installed },
		"opkg unavailable":     func(w *workerFixture) { w.failCommand = "list-installed blanc-xkeen" },
		"missing dependency":   func(w *workerFixture) { w.ca = "" },
	} {
		t.Run(name, func(t *testing.T) {
			w := testUpdater(t)
			setup(w)
			err := w.u.Check(t.Context(), "r1")
			if err == nil || strings.Contains(err.Error(), "private") || len(w.f.requests) != 0 || w.u.State("r1").Checked {
				t.Fatalf("unsafe check: %v, %v", err, w.f.requests)
			}
		})
	}
}

func TestUpdateWorkerPreflightAndOutcome(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*workerFixture, *updateRequest)
		want     error
		installs int
	}{
		{"invalid signature", func(w *workerFixture, r *updateRequest) { r.Offer.Signature[0]++ }, errReleaseSignature, 0},
		{"changed arch", func(w *workerFixture, r *updateRequest) { w.arch = "arch mips-3.4 1" }, errUpdateLocal, 0},
		{"version drift", func(w *workerFixture, r *updateRequest) { w.installed = "blanc-xkeen - " + fixtureNext + "\n" }, errUpdateLocal, 0},
		{"disk full", func(w *workerFixture, r *updateRequest) {
			w.u.system.space = func(string) (int64, error) { return 1, nil }
		}, errUpdateSpace, 0},
		{"disk unknown", func(w *workerFixture, r *updateRequest) {
			w.u.system.space = func(string) (int64, error) { return 0, os.ErrPermission }
		}, errUpdateSpace, 0},
		{"download", func(w *workerFixture, r *updateRequest) {
			w.f.change = func(_ string, r *http.Response) { r.StatusCode = 503 }
		}, errReleaseUnavailable, 0},
		{"tampered", func(w *workerFixture, r *updateRequest) { w.f.ipk[0]++ }, errReleaseSignature, 0},
		{"wrong signed ABI", func(w *workerFixture, r *updateRequest) {
			w.sign(fixtureIPK(t, "mips-3.4", fixtureFiles("mips-3.4"), nil))
			*r = w.request()
		}, errReleaseInvalid, 0},
		{"missing state", func(w *workerFixture, r *updateRequest) {
			if err := os.Remove(filepath.Join(w.u.system.root, "etc/blanc-xkeen/key.pem")); err != nil {
				t.Fatal(err)
			}
		}, errUpdateBackup, 0},
		{"changed Home", func(w *workerFixture, r *updateRequest) { w.noHome = true }, errHome, 0},
		{"opkg failure", func(w *workerFixture, r *updateRequest) { w.failCommand = "install" }, errUpdateInstall, 1},
		{"old version", func(w *workerFixture, r *updateRequest) { w.noUpgrade = true }, errUpdateHealth, 1},
		{"service absent", func(w *workerFixture, r *updateRequest) { w.failCommand = "status" }, errUpdateHealth, 1},
		{"TLS timeout", func(w *workerFixture, r *updateRequest) { w.noTLS = true }, errUpdateHealth, 1},
		{"success", func(*workerFixture, *updateRequest) {}, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := testUpdater(t)
			if err := os.Mkdir(w.dir(), 0700); err != nil {
				t.Fatal(err)
			}
			req := w.request()
			tc.change(w, &req)
			w.f.requests = nil
			err := w.u.system.upgrade(nil, req)
			if err != tc.want || w.installs != tc.installs {
				t.Fatalf("got err=%v installs=%d", err, w.installs)
			}
			if len(w.f.requests) > 1 || len(w.f.requests) == 1 && w.f.requests[0] != fixtureBase+w.f.name {
				t.Fatalf("unnecessary requests %v", w.f.requests)
			}
			if tc.want == nil && (w.probes != 1 || !slices.Equal(w.f.requests, []string{fixtureBase + w.f.name})) {
				t.Fatal("missing download or TLS probe")
			}
			if tc.name == "TLS timeout" && w.probes == 0 {
				t.Fatal("missing TLS probe")
			}
			files, err := os.ReadDir(w.dir())
			if err != nil || len(files) > 1 || len(files) == 1 && files[0].Name() != "backup" {
				t.Fatalf("left temporary files %v %v", files, err)
			}
		})
	}
}

func (w *workerFixture) check() string {
	w.t.Helper()
	if err := w.u.Check(w.t.Context(), "r1"); err != nil {
		w.t.Fatal(err)
	}
	s := w.u.State("r1")
	if s.Installed != packageVersion || !s.Checked || s.Available != fixtureNext || s.ID == "" || s.Installing || s.Error != "" {
		w.t.Fatalf("missing verified offer: %+v", s)
	}
	return s.ID
}

func TestUpdateOfferRequiresCurrentRevisionAndSingleConfirmation(t *testing.T) {
	w := testUpdater(t)
	initial := w.u.State("r1")
	if initial.Checked || initial.Installed != packageVersion || len(w.f.requests) != 0 || w.u.Busy() {
		t.Fatalf("non-local initial state %+v", initial)
	}
	id := w.check()
	if w.u.State("r2").ID != "" || w.u.Start(id, "r2") != errUpdateOffer || w.u.Start("other", "r1") != errUpdateOffer {
		t.Fatal("accepted stale revision or forged ID")
	}
	id = w.check()
	w.u.expires = time.Now().Add(-time.Second)
	if w.u.State("r1").Checked || w.u.Start(id, "r1") != errUpdateOffer {
		t.Fatal("accepted expired ID")
	}
	id = w.check()
	w.u.launch = func(*os.File, updateRequest) error { return errors.New("private launch path") }
	if err := w.u.Start(id, "r1"); err != errUpdateLaunch || w.u.Busy() {
		t.Fatalf("launch: %v", err)
	}
	if w.u.Start(id, "r1") != errUpdateOffer {
		t.Fatal("reused offer")
	}
	got := w.u.State("r1")
	if got.Installing || got.Result != "failed" || got.Target != fixtureNext || got.Error != errUpdateLaunch.Error() {
		t.Fatalf("launch result %+v", got)
	}
	w.f.release["tag_name"] = "v1.5.0"
	if err := w.u.Check(t.Context(), "r1"); err != nil {
		t.Fatal(err)
	}
	got = w.u.State("r1")
	if !got.Checked || got.Available != "" || got.ID != "" || got.Error != "" {
		t.Fatalf("already current %+v", got)
	}
}

func TestUpdateViewerDuringRestartAndAfterInterruption(t *testing.T) {
	for _, outcome := range []string{"updated", "interrupted", "failed"} {
		t.Run(outcome, func(t *testing.T) {
			w := testUpdater(t)
			viewer := newPanelUpdater(testLAN())
			viewer.system = w.u.system
			if err := viewer.Check(t.Context(), "r1"); err != nil {
				t.Fatal(err)
			}
			otherID := viewer.State("r1").ID
			viewer.launch = func(*os.File, updateRequest) error { t.Fatal("started a second worker"); return nil }
			id := w.check()
			w.u.launch = func(lock *os.File, r updateRequest) error {
				if !viewer.Busy() || viewer.Check(t.Context(), "r1") != errUpdateBusy || viewer.Start(otherID, "r1") != errUpdateBusy {
					t.Fatal("competing process did not observe update lock")
				}
				state := viewer.State("r1")
				if !state.Installing || state.ID != "" || state.Target != fixtureNext || state.Result != "" {
					t.Fatalf("while installing: %+v", state)
				}
				if outcome == "interrupted" {
					return nil
				}
				if outcome == "failed" {
					w.failCommand = "install"
				}
				if err := w.u.system.worker(lock, r); (err != nil) != (outcome == "failed") {
					t.Fatalf("worker: %v", err)
				}
				return nil
			}
			if err := w.u.Start(id, "r1"); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(w.dir(), "status.json"))
			if err != nil || len(data) > 1024 || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("password")) || bytes.Contains(data, []byte("192.168")) {
				t.Fatalf("unsafe record %q %v", data, err)
			}
			for path, mode := range map[string]os.FileMode{w.dir(): 0700, filepath.Join(w.dir(), "status.json"): 0600} {
				if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != mode {
					t.Fatal("unsafe permissions", info, err)
				}
			}
			if outcome == "updated" {
				if state := w.u.State("r1"); state.Result == "updated" {
					t.Error("claimed a different version was running after rollback")
				}
				old := packageVersion
				packageVersion = fixtureNext
				defer func() { packageVersion = old }()
			}
			after := newPanelUpdater(testLAN())
			after.system = w.u.system
			state := after.State("r1")
			if state.Installing || state.Target != fixtureNext || after.Busy() {
				t.Fatalf("stuck after restart: %+v", state)
			}
			switch outcome {
			case "updated":
				if state.Result != "updated" || state.Error != "" {
					t.Fatalf("lost success: %+v", state)
				}
			case "failed":
				if state.Result != "failed" || state.Error != errUpdateInstall.Error() {
					t.Fatalf("lost failure: %+v", state)
				}
			default:
				if state.Result != "failed" || state.Error != errUpdateInterrupted.Error() || w.installs != 0 {
					t.Fatalf("wrong crash outcome: %+v", state)
				}
			}
		})
	}
}

func TestUpdateDoesNotFollowUnsafePaths(t *testing.T) {
	for _, name := range []string{"var", "directory", "status", "permissions"} {
		t.Run(name, func(t *testing.T) {
			w := testUpdater(t)
			id := w.check()
			other := t.TempDir()
			if err := os.Chmod(other, 0755); err != nil {
				t.Fatal(err)
			}
			var err error
			switch name {
			case "var":
				if err = os.Remove(filepath.Dir(w.dir())); err == nil {
					err = os.Symlink(other, filepath.Dir(w.dir()))
				}
			case "directory":
				err = os.Symlink(other, w.dir())
			case "status":
				if err = os.Mkdir(w.dir(), 0700); err == nil {
					err = os.Symlink(other, filepath.Join(w.dir(), "status.json"))
				}
			case "permissions":
				if err = os.Mkdir(w.dir(), 0700); err == nil {
					err = os.Chmod(w.dir(), 0777)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := w.u.Start(id, "r1"); err == nil || w.u.Busy() {
				t.Fatalf("unsafe launch: %v", err)
			}
			if info, err := os.Lstat(other); err != nil || info.Mode().Perm() != 0755 {
				t.Fatal("changed target permissions")
			}
			if files, err := os.ReadDir(other); err != nil || len(files) != 0 {
				t.Fatal("wrote through a link")
			}
		})
	}
}

func TestUpdateCorruptStatusAllowsExplicitRetry(t *testing.T) {
	w := testUpdater(t)
	if err := os.Mkdir(w.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.dir(), "status.json")
	writeConfigFile(t, path, `{"result":"updated","target":"private`)
	got := w.u.State("r1")
	if got.Installing || got.Result != "failed" || got.Error != errUpdateInterrupted.Error() || got.Target != "" {
		t.Fatalf("corrupt marker: %+v", got)
	}
	id := w.check()
	called := false
	w.u.launch = func(*os.File, updateRequest) error { called = true; return nil }
	if err := w.u.Start(id, "r1"); err != nil || !called {
		t.Fatalf("could not explicitly retry: %v", err)
	}
}

func TestUpdateRefusesChangedDiskPackageBeforeInstall(t *testing.T) {
	w := testUpdater(t)
	if err := os.Mkdir(w.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	w.u.system.home = func(context.Context) (routerProfile, []routerInterface, error) {
		changed := bytes.Clone(w.f.ipk)
		changed[len(changed)/2] ^= 1
		writeConfigFile(t, filepath.Join(w.dir(), "work", w.f.name), string(changed))
		return testLAN(), nil, nil
	}
	w.u.system.install = func(*os.File, string) error { t.Fatal("opkg invoked on changed bytes"); return nil }
	if err := w.u.system.upgrade(nil, w.request()); err != errReleaseSignature {
		t.Fatalf("wrong result: %v", err)
	}
}

func TestUpdateSignedTruncatedProgramNeverInstalls(t *testing.T) {
	w := testUpdater(t)
	if err := os.Mkdir(w.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	files := fixtureFiles(fixtureABI)
	files[10].data = files[10].data[:20]
	w.sign(fixtureIPK(t, fixtureABI, files, nil))
	err := w.u.system.upgrade(nil, w.request())
	if w.installs != 0 || err != errReleaseInvalid {
		t.Fatalf("install count = %d, result = %v", w.installs, err)
	}
}

// A second tab reads /api/state after the update is accepted. Hold the
// guard's real directory lock, advancing only the synctest clock.
func (w *workerFixture) holdGuardSnapshot(hold time.Duration) context.CancelFunc {
	g := Guard{dir: filepath.Join(w.u.system.root, "etc/blanc-xkeen")}
	ctx, cancel := context.WithTimeout(w.t.Context(), hold)
	go func() {
		if err := g.locked(func() error { <-ctx.Done(); return nil }); err != nil {
			w.t.Error(err)
		}
	}()
	synctest.Wait()
	return cancel
}

func TestUpdateWorkerWaitsForGuardSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name          string
		hold, maxWait time.Duration
		installs      int
	}{
		{"uncontended", 0, 0, 1},
		{"transient", 1250 * time.Millisecond, 1300 * time.Millisecond, 1},
		{"timeout", 5 * time.Second, 3100 * time.Millisecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := testUpdater(t)
				id := w.check()
				w.f.requests = nil
				backup := filepath.Join(w.dir(), "backup")
				if err := os.MkdirAll(backup, 0700); err != nil {
					t.Fatal(err)
				}
				writeConfigFile(t, filepath.Join(backup, "snapshot"), "old")
				var result error
				w.u.launch = func(lock *os.File, req updateRequest) error {
					if tc.hold > 0 {
						release := w.holdGuardSnapshot(tc.hold)
						defer release()
					}
					result = w.u.system.worker(lock, req)
					return nil
				}
				start := time.Now()
				if err := w.u.Start(id, "r1"); err != nil {
					t.Fatal(err)
				}
				elapsed := time.Since(start)
				status := w.u.system.status()
				t.Logf("after %v: installs=%d, result=%v, status=%+v", elapsed, w.installs, result, status)
				if elapsed > tc.maxWait || w.installs != tc.installs || status.Installing ||
					!slices.Equal(w.f.requests, []string{fixtureBase + w.f.name}) {
					t.Fatalf("status %+v, downloads %v", status, w.f.requests)
				}
				if _, err := os.Stat(filepath.Join(w.dir(), "work")); !os.IsNotExist(err) {
					t.Fatal("temporary files left behind", err)
				}
				if tc.installs == 0 {
					if result != errUpdateBackupBusy || elapsed < 3*time.Second || status.Result != "failed" || status.Error != errUpdateBackupBusy.Error() {
						t.Fatal("missing backup timeout")
					}
					checkConfigFile(t, filepath.Join(backup, "snapshot"), "old")
					return
				}
				if result != nil || status.Result != "updated" || elapsed < tc.hold {
					t.Fatal("expected exactly one install after the guard released the lock")
				}
				checkConfigFile(t, filepath.Join(backup, "state/guard.enabled"), "data-guard.enabled")
				checkConfigFile(t, filepath.Join(backup, "state/boot.enabled"), "data-boot.enabled")
			})
		})
	}
}

func TestUpdateRequiresDurableBackupBeforeInstall(t *testing.T) {
	for _, failure := range []string{"state", "staged", "published", "source", "none"} {
		t.Run(failure, func(t *testing.T) {
			w := testUpdater(t)
			dir := w.dir()
			backup, previous := filepath.Join(dir, "backup"), filepath.Join(dir, "previous")
			work := filepath.Join(dir, "work")
			staged := filepath.Join(work, "backup")
			if err := os.MkdirAll(backup, 0700); err != nil {
				t.Fatal(err)
			}
			writeConfigFile(t, filepath.Join(backup, "snapshot"), "old")
			var calls []string
			w.u.system.syncDir = func(path string) error {
				var step string
				switch path {
				case filepath.Join(staged, "state"):
					step = "state"
				case staged:
					step = "staged"
				case dir, work:
					if _, err := os.Lstat(filepath.Join(backup, "rollback.ipk")); err != nil {
						return nil
					}
					if path == dir {
						step = "published"
					} else {
						step = "source"
					}
					checkConfigFile(t, filepath.Join(previous, "snapshot"), "old")
				default:
					return nil
				}
				calls = append(calls, step)
				if step == failure {
					return os.ErrPermission
				}
				return nil
			}
			err := w.u.system.upgrade(nil, w.request())
			if failure != "none" {
				if err != errUpdateBackup || w.installs != 0 {
					t.Fatalf("sync failed at %s, result = %v, installs = %d", failure, err, w.installs)
				}
				if failure == "published" || failure == "source" {
					checkConfigFile(t, filepath.Join(previous, "snapshot"), "old")
				} else {
					checkConfigFile(t, filepath.Join(backup, "snapshot"), "old")
				}
				return
			}
			if err != nil || w.installs != 1 || !slices.Equal(calls, []string{"state", "staged", "published", "source"}) {
				t.Fatalf("backup publication order %v, result = %v, installs = %d", calls, err, w.installs)
			}
			if _, err := os.Lstat(previous); !os.IsNotExist(err) {
				t.Fatal("retained an extra backup")
			}
		})
	}
}

func TestUpdateSyncsStatusAndTopLevelDirectoryBeforeLaunch(t *testing.T) {
	for _, failure := range []string{"var", "status", "none"} {
		t.Run(failure, func(t *testing.T) {
			w := testUpdater(t)
			id := w.check()
			var calls []string
			w.u.system.syncDir = func(path string) error {
				step := "var"
				if path == w.dir() {
					step = "status"
					if r, err := w.u.system.record(); err != nil || r.Target != fixtureNext || r.Result != "installing" {
						t.Fatal("status was not staged")
					}
				} else if path != filepath.Dir(w.dir()) {
					t.Fatalf("unexpected sync of %s", path)
				}
				calls = append(calls, step)
				if step == failure {
					return os.ErrPermission
				}
				return nil
			}
			launched := false
			w.u.launch = func(*os.File, updateRequest) error {
				launched = true
				if !slices.Equal(calls, []string{"var", "status"}) {
					t.Fatalf("launched before syncs: %v", calls)
				}
				return nil
			}
			err := w.u.Start(id, "r1")
			if (err == nil) != (failure == "none") || launched != (failure == "none") {
				t.Fatalf("launch=%t, err=%v", launched, err)
			}
		})
	}
}

func TestUpdateUnavailableDoesNotLookLikeBusyOrHideAStorageError(t *testing.T) {
	w := testUpdater(t)
	id := w.check()
	// A missing update directory is normal on first launch. Reading status
	// must not create it or consult opkg or GitHub.
	if _, err := os.Lstat(w.dir()); !os.IsNotExist(err) {
		t.Fatal("status created an update directory")
	}
	if err := os.Symlink(t.TempDir(), w.dir()); err != nil {
		t.Fatal(err)
	}
	w.f.requests = nil
	s := w.u.State("r1")
	if !s.Unavailable || s.Error != errUpdateState.Error() || s.Installing || s.ID != "" || w.u.Busy() {
		t.Fatalf("unexpected status %+v", s)
	}
	if err := w.u.Check(t.Context(), "r1"); err != errUpdateState || len(w.f.requests) > 0 {
		t.Fatalf("unsafe check %v", err)
	}
	if err := w.u.Start(id, "r1"); err != errUpdateState {
		t.Fatalf("unsafe start %v", err)
	}
	if err := os.Remove(w.dir()); err != nil {
		t.Fatal(err)
	}
	if s := w.u.State("r1"); s.Unavailable || s.Installing {
		t.Fatalf("first launch %+v", s)
	}
	if err := os.Remove(filepath.Dir(w.dir())); err != nil {
		t.Fatal(err)
	}
	if s := w.u.State("r1"); s.Unavailable || s.Installing {
		t.Fatalf("updater absent %+v", s)
	}
}

func TestUpdateLockFailureIsNotContention(t *testing.T) {
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if err := lockStateDir(f, syscall.LOCK_SH); err != syscall.EBADF || time.Since(start) != 0 {
			t.Fatalf("backup retried or lost a lock error: %v", err)
		}
	})
	for _, mode := range []int{syscall.LOCK_EX, syscall.LOCK_SH} {
		if err := tryUpdateLock(f, mode); err != errUpdateState {
			t.Errorf("lock mode %d, err %v", mode, err)
		}
	}
}
