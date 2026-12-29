package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	configOld    = `{"tag":"vless-reality", "protocol":"vless","settings":{"note":"\\\"https://test/#/*}"}}`
	configNew    = `{"protocol":"vless","settings":{"id":"new"},"tag":"vless-reality"}`
	configBefore = "// " + configOld + "\r\n" + `{"other":{"outbounds":[` + configOld + `]}, "outbounds":[
	{"tag":"direct","protocol":"freedom"},
	/* } ] */  `
	configAfter = `, // keep comment
	{"tag":"block","protocol":"blackhole"}]}` + "\r\n"
	configOriginal = configBefore + configOld + configAfter
	configChanged  = configBefore + configNew + configAfter
)

func writeConfigFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkConfigFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s differs: %q, %v", filepath.Base(path), got, err)
	}
}

// All test configurations, including the browser preview, use in-memory
// protection and staged files. Never run firewall tools or query a router.
type simulatedGuard struct {
	profile routerProfile
	status  GuardStatus
	reads   int
	ensure  func() error
	set     func(bool) error
}

func (g *simulatedGuard) Snapshot() (GuardStatus, routerProfile) {
	g.reads++
	return g.status, g.profile
}
func (g *simulatedGuard) Ensure() error {
	if g.ensure != nil {
		return g.ensure()
	}
	return nil
}
func (g *simulatedGuard) EnsureFor(expected routerProfile) error {
	if expected != g.profile {
		return errGuardChanged
	}
	return g.Ensure()
}
func (g *simulatedGuard) SetBootFor(enabled bool, expected routerProfile) error {
	if expected != g.profile {
		return errGuardChanged
	}
	if !g.status.Enabled || !g.status.Active {
		return errBootNeedsGuard
	}
	g.status.BootActive = enabled
	g.status.BootEnabled = enabled
	g.status.BootError = ""
	return nil
}
func (g *simulatedGuard) SetFor(enabled bool, expected routerProfile) error {
	if expected != g.profile {
		return errGuardChanged
	}
	if g.status.BootEnabled && !enabled {
		return errBootFirst
	}
	if g.set != nil {
		return g.set(enabled)
	}
	g.status = GuardStatus{Enabled: enabled, Active: enabled}
	return nil
}

func configFixture(t *testing.T) (*ConfigManager, string) {
	t.Helper()
	profile := testLAN()
	profile.Arch, profile.Policy, profile.PolicyName = "aarch64-3.10", "Policy7", "Xkeen"
	profile.Mark, profile.Table4, profile.Table6, profile.WAN = "1a2b", 4103, 7103, "PPPoE2"
	m := &ConfigManager{
		Dir: t.TempDir(), StateDir: t.TempDir(),
		Guard:   &simulatedGuard{profile: profile},
		Test:    func(string) error { return nil },
		Restart: func() error { return nil },
	}
	path := filepath.Join(m.Dir, "04_outbounds.json")
	writeConfigFile(t, path, configOriginal)
	return m, path
}

func onlyConfigBackup(t *testing.T, m *ConfigManager) string {
	t.Helper()
	backups, err := filepath.Glob(filepath.Join(m.StateDir, "*.bak"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected one backup, got %d: %v", len(backups), err)
	}
	return backups[0]
}

func TestConfigOnlyReplacesActiveObject(t *testing.T) {
	m, path := configFixture(t)
	if cur, err := m.Current(); err != nil || string(cur) != configOld || m.HasBackup() {
		t.Fatalf("initial state: %s %v", cur, err)
	}
	writeConfigFile(t, filepath.Join(m.Dir, "05_routing.json"), "{}")
	var testDir string
	m.Test = func(dir string) error {
		testDir = dir
		checkConfigFile(t, path, configOriginal)
		checkConfigFile(t, filepath.Join(dir, "04_outbounds.json"), configChanged)
		checkConfigFile(t, filepath.Join(dir, "05_routing.json"), "{}")
		return nil
	}
	restarted := false
	m.Restart = func() error {
		checkConfigFile(t, path, configChanged)
		restarted = true
		return nil
	}
	if err := m.Apply(json.RawMessage(configNew)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(testDir); testDir == "" || !os.IsNotExist(err) || !restarted || !m.HasBackup() {
		t.Fatalf("staging, restart, or backup failed: %q %v", testDir, err)
	}
	if files, err := os.ReadDir(m.Dir); err != nil || len(files) != 2 {
		t.Fatalf("extra files: %v %v", files, err)
	}
	if cur, err := m.Current(); err != nil || string(cur) != configNew {
		t.Fatalf("current state: %s %v", cur, err)
	}
}

func TestConfigRestartFailedRollsBack(t *testing.T) {
	m, path := configFixture(t)
	attempts := 0
	m.Restart = func() error {
		attempts++
		if attempts == 1 {
			checkConfigFile(t, path, configChanged)
			return errors.New("secret settings")
		}
		checkConfigFile(t, path, configOriginal)
		return nil
	}
	if err := m.Apply(json.RawMessage(configNew)); err == nil || strings.Contains(err.Error(), "secret") || attempts != 2 {
		t.Fatalf("restart attempts = %d, error = %v", attempts, err)
	}
	checkConfigFile(t, path, configOriginal)
}

func TestConfigRestartTimeoutStopsOnlyFailedGroup(t *testing.T) {
	m, path := configFixture(t)
	script := filepath.Join(t.TempDir(), "init")
	// The first restart waits for its worker. The rollback starts a service
	// in the background and exits successfully, like an init script.
	writeConfigFile(t, script, `#!/bin/sh
[ "$1" = restart ] || exit 1
if [ -f "$0.started" ]; then
    (sleep 1 && echo running > "$0.service") &
    exit 0
fi
(: > "$0.started" && sleep 1 && echo stale > "$0.late") &
wait
`)
	// A concurrent command in another group must be unaffected by timeout.
	other := exec.CommandContext(t.Context(), "sleep", "1")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.Wait(); err != nil {
			t.Errorf("unrelated command interrupted: %v", err)
		}
	}()
	attempts := 0
	m.Restart = func() error {
		attempts++
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		err := runRestart(exec.CommandContext(ctx, "/bin/sh", script, "restart"))
		if attempts == 1 {
			checkConfigFile(t, script+".started", "")
			if err == nil || ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("initial restart did not time out: %v, %v", err, ctx.Err())
			}
		} else if err != nil {
			t.Fatalf("rollback restart: %v", err)
		}
		return err
	}
	if err := m.Apply(json.RawMessage(configNew)); err == nil || attempts != 2 {
		t.Fatalf("expected rollback, attempts = %d, error = %v", attempts, err)
	}
	checkConfigFile(t, path, configOriginal)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(script + ".late"); !os.IsNotExist(err) {
			t.Fatal("a child of the timed-out restart ran after rollback")
		}
		if data, _ := os.ReadFile(script + ".service"); string(data) == "running\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("successful restart lost its background service")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConfigRejectsAmbiguousOrInvalidInput(t *testing.T) {
	m, path := configFixture(t)
	m.Test = func(string) error { t.Fatal("validated unsafe file"); return nil }
	m.Restart = func() error { t.Fatal("restarted"); return nil }
	for _, candidate := range []string{
		`{}`, `{"tag":"vless-reality","protocol":"freedom"}`,
		`{"tag":"direct","protocol":"vless"}`,
		`{"tag":"direct","tag":"vless-reality","protocol":"vless"}`,
		`{"tag":"vless-reality","protocol":"freedom","Protocol":"vless"}`,
		configNew + "," + configOld, configNew + ",{}", configNew + " garbage",
	} {
		writeConfigFile(t, path, configOriginal)
		if err := m.Apply(json.RawMessage(candidate)); err == nil {
			t.Errorf("accepted replacement %q", candidate)
		}
	}
	for _, bad := range []string{
		`{"outbounds":[]}`, `{"outbounds":[` + configOld + `],"outbounds":[]}`,
		configBefore + configOld + "," + configOld + configAfter,
		configBefore + configOld + `,{"tag":"vless-reality","protocol":"dns"}` + configAfter,
		configBefore + `{"tag":"vless-reality","protocol":"dns"}` + configAfter,
		configBefore + `{"tag":"other","tag":"vless-reality","protocol":"vless"}` + configAfter,
		configOriginal + "{}",
	} {
		writeConfigFile(t, path, bad)
		if _, err := m.Current(); err == nil {
			t.Errorf("accepted %q", bad)
		}
		if err := m.Apply(json.RawMessage(configNew)); err == nil {
			t.Errorf("changed %q", bad)
		}
		checkConfigFile(t, path, bad)
	}
}

func TestConfigRefusesChangesDuringValidation(t *testing.T) {
	for _, change := range []string{"rejected", "edited", "replaced", "symlink"} {
		t.Run(change, func(t *testing.T) {
			m, path := configFixture(t)
			want := configOriginal
			m.Test = func(dir string) error {
				switch change {
				case "rejected":
					return errors.New("secret")
				case "edited":
					want += " "
					writeConfigFile(t, path, want)
				default:
					other := filepath.Join(t.TempDir(), "other")
					writeConfigFile(t, other, want)
					if change == "replaced" {
						if err := os.Rename(other, path); err != nil {
							t.Fatal(err)
						}
					} else {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(other, path); err != nil {
							t.Fatal(err)
						}
					}
				}
				return nil
			}
			m.Restart = func() error { t.Fatal("restarted"); return nil }
			if err := m.Apply(json.RawMessage(configNew)); err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("apply: %v", err)
			}
			checkConfigFile(t, path, want)
			if m.HasBackup() {
				t.Fatal("unexpected backup")
			}
		})
	}
}

func TestConfigRestoreRetryAndPreviousBackup(t *testing.T) {
	m, path := configFixture(t)
	if err := m.Apply(json.RawMessage(configNew)); err != nil {
		t.Fatal(err)
	}
	m.Restart = func() error { return errors.New("secret") }
	if err := m.Apply(json.RawMessage(configOld)); err == nil {
		t.Fatal("expected failed restart")
	}
	checkConfigFile(t, path, configChanged)
	if err := m.Restore(); err == nil || !m.HasBackup() {
		t.Fatalf("failed restore lost backup: %v", err)
	}
	checkConfigFile(t, path, configChanged)
	m.Restart = func() error { return nil }
	m.Test = func(dir string) error {
		checkConfigFile(t, filepath.Join(dir, "04_outbounds.json"), configOriginal)
		return nil
	}
	if err := m.Restore(); err != nil || m.HasBackup() {
		t.Fatalf("restore failed: %v", err)
	}
	checkConfigFile(t, path, configOriginal)
}

func TestConfigRestoreNeverClobbersManualEdits(t *testing.T) {
	m, path := configFixture(t)
	if err := m.Apply(json.RawMessage(configNew)); err != nil {
		t.Fatal(err)
	}
	m.Restart = func() error { t.Fatal("restarted"); return nil }
	writeConfigFile(t, path, configChanged+" // edited")
	if err := m.Restore(); err == nil || m.HasBackup() {
		t.Fatalf("edited file treated as ours: %v", err)
	}
	checkConfigFile(t, path, configChanged+" // edited")
}

func TestConfigRestartNeedsStableNewPID(t *testing.T) {
	for _, tc := range []struct {
		before, after, confirmed string
		ok                       bool
	}{
		{"12", "13", "13", true},
		{"", "21", "21", true},
		{"12", "12", "12", false},
		{"12", "13", "", false},
		{"12", "13", "14", false},
		{"12", "12 13", "12 13", false},
		{"12 13", "13", "13", false},
		{"", "", "", false},
	} {
		if stableNewXray(strings.Fields(tc.before), strings.Fields(tc.after), strings.Fields(tc.confirmed)) != tc.ok {
			t.Errorf("unexpected PID check: %+v", tc)
		}
	}
}

func TestConfigSecretsPrivateAndRollbackPreservesMode(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		m, path := configFixture(t)
		if err := os.Chmod(path, 0777); err != nil {
			t.Fatal(err)
		}
		checkMode := func(name string, want os.FileMode) {
			t.Helper()
			fi, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != want {
				t.Fatalf("mode %o, want %o", got, want)
			}
		}
		tries := 0
		m.Restart = func() error {
			tries++
			if tries == 1 {
				checkMode(path, 0600)
				if rollback {
					return errors.New("restart failed")
				}
			}
			return nil
		}
		err := m.Apply(json.RawMessage(configNew))
		if rollback {
			if err == nil {
				t.Fatal("failed restart was ignored")
			}
			checkMode(path, 0777)
		} else {
			if err != nil {
				t.Fatal(err)
			}
			checkMode(path, 0600)
			backup := onlyConfigBackup(t, m)
			checkMode(backup, 0600)
			checkConfigFile(t, backup, configOriginal)
		}
	}
}

func TestConfigRestoreRejectsExtraObjectsInBackup(t *testing.T) {
	m, path := configFixture(t)
	if err := m.Apply(json.RawMessage(configNew)); err != nil {
		t.Fatal(err)
	}
	writeConfigFile(t, onlyConfigBackup(t, m), configBefore+configOld+`,{"tag":"other","protocol":"freedom"}`+configAfter)
	if err := m.Restore(); err == nil {
		t.Fatal("restored different set of outbounds")
	}
	checkConfigFile(t, path, configChanged)
}

func TestConfigRollbackNeverClobbersManualEdits(t *testing.T) {
	m, path := configFixture(t)
	m.Restart = func() error {
		writeConfigFile(t, path, configChanged+" // edited")
		return errors.New("secret")
	}
	if err := m.Apply(json.RawMessage(configNew)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected sanitized rollback failure: %v", err)
	}
	checkConfigFile(t, path, configChanged+" // edited")
	checkConfigFile(t, onlyConfigBackup(t, m), configOriginal)
}

func TestConfigKeepsBackupIfChangedDuringRollbackRestart(t *testing.T) {
	for _, retryErr := range []error{nil, errors.New("failed again")} {
		m, path := configFixture(t)
		attempts := 0
		m.Restart = func() error {
			attempts++
			if attempts == 1 {
				return errors.New("start failed")
			}
			checkConfigFile(t, path, configOriginal)
			writeConfigFile(t, path, configOriginal+" // edited")
			return retryErr
		}
		if err := m.Apply(json.RawMessage(configNew)); !errors.Is(err, errConfigChanged) {
			t.Errorf("expected concurrent edit after rollback, got %v", err)
		}
		checkConfigFile(t, path, configOriginal+" // edited")
		checkConfigFile(t, onlyConfigBackup(t, m), configOriginal)
	}
}
