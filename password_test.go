package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	setupPath       = "/api/setup"
	passwordPath    = "/api/password"
	ownerPassphrase = "  Новый пароль 🏔️  "
)

func ownerClient(t *testing.T, m *ConfigManager) *webClient {
	t.Helper()
	app, err := newPanel(m, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	app.updates = &previewUpdates{app: app}
	return &webClient{t: t, app: app}
}

func newOwner(t *testing.T) (*webClient, string) {
	t.Helper()
	m, _ := configFixture(t)
	c := ownerClient(t, m)
	if _, err := os.Lstat(filepath.Join(m.StateDir, "password")); !os.IsNotExist(err) {
		t.Fatal("first start created a login before setup")
	}
	path := filepath.Join(m.StateDir, "setup-code")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSuffix(string(raw), "\n")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || len(decoded) < 12 {
		t.Fatal("invalid setup code")
	}
	for path, mode := range map[string]os.FileMode{m.StateDir: os.ModeDir | 0700, path: 0600} {
		if info, err := os.Lstat(path); err != nil || info.Mode() != mode {
			t.Fatal("insecure setup file or directory")
		}
	}
	return c, code
}

func ownerRequest(path, proof, next string) map[string]string {
	key := "currentPassword"
	if path == setupPath {
		key = "code"
	}
	return map[string]string{key: proof, "newPassword": next, "confirmPassword": next}
}

func checkSignedOut(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	cookies := w.Result().Cookies()
	if w.Body.Len() != 0 || len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].Path != "/api/" || cookies[0].MaxAge >= 0 || cookies[0].Value != "" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("successful password write did not terminate the session")
	}
}

func assertSetupState(t *testing.T, c *webClient, pending bool) {
	t.Helper()
	w := c.send(c.request("/api/state", nil), 401)
	var state map[string]any
	if json.Unmarshal(w.Body.Bytes(), &state) != nil || state["error"] == nil {
		t.Fatal("missing signed out response")
	}
	if pending {
		if len(state) != 2 || state["setupRequired"] != true {
			t.Fatal("first-run flag missing or leaked dashboard")
		}
	} else if len(state) != 1 {
		t.Fatal("unexpected fields after setup")
	}
}

func checkVerifier(t *testing.T, dir, pass string) string {
	t.Helper()
	path := filepath.Join(dir, "password")
	if info, err := os.Lstat(path); err != nil || info.Mode() != 0600 {
		t.Fatal("unsafe password file")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(pass)) {
		t.Fatal("missing or plaintext password")
	}
	record := strings.TrimSuffix(string(data), "\n")
	fields := strings.Split(record, "$")
	if len(fields) != 5 || fields[0] != "v1" || fields[1] != "pbkdf2-sha256" || fields[2] != "600000" {
		t.Fatal("unexpected password format")
	}
	salt, e1 := base64.RawURLEncoding.Strict().DecodeString(fields[3])
	key, e2 := base64.RawURLEncoding.Strict().DecodeString(fields[4])
	want, e3 := pbkdf2.Key(sha256.New, pass, salt, 600000, 32)
	if e1 != nil || e2 != nil || e3 != nil || len(salt) < 16 || !bytes.Equal(key, want) {
		t.Fatal("incorrect password verifier")
	}
	return record
}

func TestOwnerFirstStartAndRestart(t *testing.T) {
	c, code := newOwner(t)
	_, other := newOwner(t)
	if code == other {
		t.Fatal("shared setup code")
	}
	m := c.app.config
	c = ownerClient(t, m)
	assertSetupState(t, c, true)
	c.send(c.request("/setup-code", nil), 404)
	c.send(c.request("/api/login", map[string]string{"password": code}), 401)
	c.send(c.request("/api/login", map[string]string{"password": ""}), 401)
	c.send(c.request(passwordPath, ownerRequest(passwordPath, code, ownerPassphrase)), 401)
	c.send(c.request(setupPath, map[string]string{"newPassword": ownerPassphrase, "confirmPassword": ownerPassphrase}), 400)
	c.send(c.request(setupPath, ownerRequest(setupPath, other, ownerPassphrase)), 403)
	assertSetupState(t, c, true)
	request := ownerRequest(setupPath, code, ownerPassphrase)
	checkSignedOut(t, c.send(c.request(setupPath, request), 204))
	assertSetupState(t, c, false)
	c.send(c.request(setupPath, request), 409)
	verifier := checkVerifier(t, m.StateDir, ownerPassphrase)
	setupFile := filepath.Join(m.StateDir, "setup-code")
	if _, err := os.Lstat(setupFile); !os.IsNotExist(err) {
		t.Fatal("used code still on disk")
	}
	// A crash between password commit and cleanup must never reopen setup.
	writeConfigFile(t, setupFile, code+"\n")
	c = ownerClient(t, m)
	assertSetupState(t, c, false)
	c.send(c.request(setupPath, request), 409)
	for _, wrong := range []string{code, verifier, strings.TrimSpace(ownerPassphrase)} {
		c.send(c.request("/api/login", map[string]string{"password": wrong}), 401)
	}
	c.state("login", map[string]string{"password": ownerPassphrase})
}

func TestOwnerChangeRevokesAllSessionsAndPreservesSettings(t *testing.T) {
	c := makePanel(t)
	legacy := c.app.password
	before := c.state("import", c.login().source(testFeed))
	second := &webClient{t: t, app: c.app}
	second.login()
	body := ownerRequest(passwordPath, legacy, ownerPassphrase)
	c.send(c.request(passwordPath, ownerRequest(passwordPath, "wrong", ownerPassphrase)), 403)
	c.send(c.request(passwordPath, ownerRequest(passwordPath, legacy, legacy)), 422)
	second.state("state", nil)
	checkSignedOut(t, c.send(c.request(passwordPath, body), 204))
	assertSetupState(t, c, false)
	assertSetupState(t, second, false)
	second.send(second.request(passwordPath, body), 401)
	c.send(c.request("/api/login", map[string]string{"password": legacy}), 401)
	dir := c.app.config.StateDir
	first := checkVerifier(t, dir, ownerPassphrase)
	after := c.state("login", map[string]string{"password": ownerPassphrase})
	if before.Revision != after.Revision || len(after.Locations) != 3 {
		t.Fatal("password change affected the dashboard")
	}
	next := strings.Repeat("🏔", 128)
	c.send(c.request(passwordPath, ownerRequest(passwordPath, first, next)), 403)
	checkSignedOut(t, c.send(c.request(passwordPath, ownerRequest(passwordPath, ownerPassphrase, next)), 204))
	if strings.Split(checkVerifier(t, dir, next), "$")[3] == strings.Split(first, "$")[3] {
		t.Fatal("salt reused")
	}
	c = ownerClient(t, c.app.config)
	c.send(c.request("/api/login", map[string]string{"password": ownerPassphrase}), 401)
	c.state("login", map[string]string{"password": next})
}

func ownerFixture(t *testing.T, path string) (*webClient, string) {
	t.Helper()
	if path == setupPath {
		return newOwner(t)
	}
	c := makePanel(t)
	c.login()
	return c, c.app.password
}

func TestOwnerOriginAndStrictCommands(t *testing.T) {
	for _, path := range []string{setupPath, passwordPath} {
		t.Run(path, func(t *testing.T) {
			c, proof := ownerFixture(t, path)
			next := strings.Repeat("ы", 15)
			body := ownerRequest(path, proof, next)
			c.send(c.request(path, nil), 405)
			c.send(c.request(path+"?other=1", body), 400)
			for _, change := range []func(*http.Request){
				func(r *http.Request) { r.Host = "other.test:9443" },
				func(r *http.Request) { r.Header.Del("Origin") },
				func(r *http.Request) { r.Header.Add("Origin", panelOrigin) },
				func(r *http.Request) { r.Header.Set("Origin", "http://192.168.1.1:9443") },
				func(r *http.Request) { r.RemoteAddr = "192.0.2.2:4134" },
				func(r *http.Request) { r.TLS = nil },
			} {
				r := c.request(path, body)
				change(r)
				c.send(r, 403)
			}
			r := c.request(path, body)
			r.Header.Set("Content-Type", "text/plain")
			c.send(r, 415)
			c.send(c.request(path, map[string]string{"newPassword": strings.Repeat("x", 8192)}), 413)
			data, _ := json.Marshal(body)
			for _, bad := range []string{
				"null", "[]", "{}", string(data) + "{}",
				`{"source":"private-server",` + string(data[1:]),
				`{"newPassword":"wrong",` + string(data[1:]),
				`{"new\u0050assword":"wrong",` + string(data[1:]),
				strings.Replace(string(data), "newPassword", "NewPassword", 1),
				strings.Replace(string(data), `"`+proof+`"`, "null", 1),
				strings.Replace(string(data), `"`+next+`"`, "9", 1),
				strings.ReplaceAll(string(data), next, next+"\xff"),
			} {
				r := c.request(path, body)
				r.Body = io.NopCloser(strings.NewReader(bad))
				c.send(r, 400)
			}
			for _, bad := range []string{"", strings.Repeat(" ", 15), strings.Repeat("\u3000", 20), strings.Repeat("ы", 14), strings.Repeat("🏔", 129), next + "\u0080", next + "\n", next + "\x00", proof} {
				c.send(c.request(path, ownerRequest(path, proof, bad)), 422)
			}
			body["confirmPassword"] = next + " "
			c.send(c.request(path, body), 422)
			body["confirmPassword"] = next
			checkSignedOut(t, c.send(c.request(path, body), 204))
		})
	}
}

func TestOwnerRateLimits(t *testing.T) {
	for _, path := range []string{setupPath, passwordPath} {
		t.Run(path, func(t *testing.T) {
			c, proof := ownerFixture(t, path)
			for range 5 {
				c.send(c.request(path, ownerRequest(path, "wrong", ownerPassphrase)), 403)
			}
			w := c.send(c.request(path, ownerRequest(path, proof, ownerPassphrase)), 429)
			if w.Header().Get("Retry-After") != "60" {
				t.Fatal("missing retry guidance")
			}
			r := c.request(path, ownerRequest(path, proof, ownerPassphrase))
			r.RemoteAddr = "192.168.1.5:2222"
			c.send(r, 204)
		})
	}
}

func TestOwnerParallelClaims(t *testing.T) {
	c, code := newOwner(t)
	start := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		r := c.request(setupPath, ownerRequest(setupPath, code, ownerPassphrase))
		go func() {
			w := httptest.NewRecorder()
			<-start
			c.app.ServeHTTP(w, r)
			results <- w.Code
		}()
	}
	close(start)
	first, second := <-results, <-results
	if second == 204 {
		first, second = second, first
	}
	if first != 204 || second != 409 && second != 423 {
		t.Fatal("expected one successful claim", first, second)
	}
	c.state("login", map[string]string{"password": ownerPassphrase})
}

type onFirstRead struct {
	io.ReadCloser
	before func()
}

func (r *onFirstRead) Read(p []byte) (int, error) {
	if r.before != nil {
		r.before()
		r.before = nil
	}
	return r.ReadCloser.Read(p)
}

func TestOwnerSlowRevokedRequest(t *testing.T) {
	c := makePanel(t)
	before := c.login()
	req := c.request("/api/import", before.source(testFeed))
	// The request passed the initial check but its body arrived after rotation.
	req.Body = &onFirstRead{req.Body, func() {
		c.send(c.request(passwordPath, ownerRequest(passwordPath, c.app.password, ownerPassphrase)), 204)
	}}
	c.send(req, 401)
	if len(c.app.locations) != 0 {
		t.Fatal("revoked session imported locations")
	}
}

func TestOwnerActiveOperations(t *testing.T) {
	for _, path := range []string{setupPath, passwordPath} {
		t.Run(path, func(t *testing.T) {
			c, proof := ownerFixture(t, path)
			body := ownerRequest(path, proof, ownerPassphrase)
			c.app.operation.Lock()
			c.send(c.request(path, body), 423)
			c.app.operation.Unlock()
			updater := c.app.updates.(*previewUpdates)
			updater.ready = time.Now().Add(time.Minute)
			c.send(c.request(path, body), 423)
			updater.ready = time.Time{}
			c.app.job = &probeJob{status: probeStatus{Running: true}}
			c.send(c.request(path, body), 423)
			c.app.job = nil
			c.app.closing = true
			c.send(c.request(path, body), 503)
			c.app.closing = false
			g := c.app.config.Guard.(*simulatedGuard)
			g.profile.WAN = ""
			g.profile.WANError = errWANBinding.Error()
			reads := g.reads
			c.send(c.request(path, body), 204)
			if g.reads != reads {
				t.Fatal("account change inspected router or dependent services")
			}
		})
	}
}

func TestOwnerUnsafeCredentialsFailClosed(t *testing.T) {
	for _, name := range []string{"password", "setup-code"} {
		for _, fault := range []string{"empty", "spaces", "invalid", "huge", "mode", "symlink", "hardlink", "directory", "iteration"} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				m, _ := configFixture(t)
				path := filepath.Join(m.StateDir, name)
				token := randomToken()
				other := filepath.Join(t.TempDir(), "fixture")
				writeConfigFile(t, other, token)
				var err error
				switch fault {
				case "empty":
					writeConfigFile(t, path, "")
				case "spaces":
					writeConfigFile(t, path, " "+token+"\n")
				case "invalid":
					writeConfigFile(t, path, strings.Repeat("?", 32))
				case "huge":
					writeConfigFile(t, path, strings.Repeat("x", 1<<16))
				case "mode":
					writeConfigFile(t, path, token)
					err = os.Chmod(path, 0)
				case "symlink":
					err = os.Symlink(other, path)
				case "hardlink":
					err = os.Link(other, path)
				case "directory":
					err = os.Mkdir(path, 0700)
				case "iteration":
					writeConfigFile(t, path, "v1$pbkdf2-sha256$999999999$"+strings.Repeat("A", 22)+"$"+strings.Repeat("A", 43))
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := newPanel(m, testLAN()); err == nil {
					t.Fatal("opened panel with invalid credentials")
				}
				if files, err := os.ReadDir(m.StateDir); err != nil || len(files) != 1 {
					t.Fatal("replaced existing credentials")
				}
				checkConfigFile(t, other, token)
			})
		}
	}
}

func TestOwnerWriteFailureKeepsAccess(t *testing.T) {
	for _, path := range []string{setupPath, passwordPath} {
		t.Run(path, func(t *testing.T) {
			c, proof := ownerFixture(t, path)
			dir := c.app.config.StateDir
			name := "password"
			if path == setupPath {
				name = "setup-code"
			}
			credential := filepath.Join(dir, name)
			body := ownerRequest(path, proof, ownerPassphrase)
			original, err := os.ReadFile(credential)
			if err != nil {
				t.Fatal(err)
			}
			writeConfigFile(t, credential, randomToken())
			c.send(c.request(path, body), 503)
			writeConfigFile(t, credential, string(original))
			if err := os.Chmod(dir, 0500); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dir, 0700)
			c.send(c.request(path, body), 503)
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			checkConfigFile(t, credential, string(original))
			if path == setupPath {
				assertSetupState(t, c, true)
				writeConfigFile(t, filepath.Join(dir, "password"), randomToken())
				c.send(c.request(path, body), 503)
				if err := os.Remove(filepath.Join(dir, "password")); err != nil {
					t.Fatal(err)
				}
			} else {
				c.state("state", nil)
			}
			c.send(c.request(path, body), 204)
		})
	}
}

func TestOwnerClosedSetupDoesNotInspectOperations(t *testing.T) {
	c := makePanel(t)
	c.app.updates.(*previewUpdates).ready = time.Now().Add(time.Minute)
	c.send(c.request(setupPath, ownerRequest(setupPath, randomToken(), ownerPassphrase)), 409)
}

func TestOwnerCredentialEndpointsRejectAmbiguousInput(t *testing.T) {
	c := makePanel(t)
	for _, bad := range []string{
		`{"password":"a","password":"b"}`,
		`{"password":"a","source":"private-server"}`,
		`{"Password":"a"}`,
		`{"password":"\ud800"}`,
		`{"password":"\udfff"}`,
		`{"password":"\ud800\u0041"}`,
	} {
		c.send(c.request("/api/login", json.RawMessage(bad)), 400)
	}
	c.send(c.request("/api/login", json.RawMessage(`{"password":"\ud83d\ude00\ufffd\\ud800"}`)), 401)
}

func TestOwnerCredentialHeaders(t *testing.T) {
	for _, path := range []string{"/api/login", setupPath, passwordPath} {
		t.Run(path, func(t *testing.T) {
			c, proof := ownerFixture(t, path)
			body := ownerRequest(path, proof, ownerPassphrase)
			if path == "/api/login" {
				body = map[string]string{"password": proof}
			}
			r := c.request(path, body)
			r.Header.Add("Content-Type", "text/plain")
			c.send(r, 415)
			r = c.request(path, body)
			r.Header.Set("Content-Type", "application/json; invalid")
			c.send(r, 415)
			c.send(c.request(path+"?password=private-server", body), 400)
		})
	}
}

func TestOwnerBusyVerificationAndBackup(t *testing.T) {
	c := makePanel(t)
	c.login()
	req := ownerRequest(passwordPath, c.app.password, ownerPassphrase)
	c.app.checking.Lock()
	c.send(c.request(passwordPath, req), 423)
	c.send(c.request("/api/login", map[string]string{"password": c.app.password}), 423)
	c.state("state", nil)
	c.app.checking.Unlock()

	// An update snapshot keeps its shared lock until the copy is complete.
	dir := c.app.config.StateDir
	lock, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	c.send(c.request(passwordPath, req), 503)
	c.state("state", nil)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	c.send(c.request(passwordPath, req), 204)
	record := checkVerifier(t, dir, ownerPassphrase)
	root, backup := updateTree(t, fixtureABI), t.TempDir()
	target := filepath.Join(root, "etc/blanc-xkeen")
	writeConfigFile(t, filepath.Join(target, "password"), record+"\n")
	writeConfigFile(t, filepath.Join(target, "setup-code"), randomToken()+"\n")
	if err := backupPanel(root, backup, fixtureABI); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(backup, "state")
	if _, err := os.Lstat(filepath.Join(state, "setup-code")); !os.IsNotExist(err) {
		t.Fatal("backup contained the setup code")
	}
	if got, err := loadPanelAccess(state, false); err != nil || !matchesPassword(got.password, ownerPassphrase) {
		t.Fatal("backup lost access")
	}
}

func TestOwnerBusyLoginLeavesSessionsUntouched(t *testing.T) {
	for _, scenario := range []string{"after setup", "legacy", "signed in", "full"} {
		t.Run(scenario, func(t *testing.T) {
			c := makePanel(t)
			password := c.app.password
			switch scenario {
			case "after setup":
				fresh, code := newOwner(t)
				c, password = fresh, ownerPassphrase
				c.send(c.request(setupPath, ownerRequest(setupPath, code, password)), 204)
			case "signed in":
				c.login()
			case "full":
				for range 16 {
					(&webClient{t: t, app: c.app}).login()
				}
			}
			before := maps.Clone(c.app.sessions)
			body := map[string]string{"password": password}
			c.app.operation.Lock()
			w := c.send(c.request("/api/login", body), 423)
			c.app.operation.Unlock()
			if cookies := w.Result().Cookies(); len(cookies) != 0 || !maps.Equal(before, c.app.sessions) {
				t.Errorf("busy login issued %d cookies, sessions before %d, after %d", len(cookies), len(before), len(c.app.sessions))
				for _, cookie := range cookies {
					blocked := &webClient{t: t, app: c.app, cookie: cookie}
					blocked.send(blocked.request("/api/state", nil), 401)
				}
			}
			if c.cookie != nil {
				c.state("state", nil)
			} else {
				c.send(c.request("/api/state", nil), 401)
			}
			c.state("login", body)
			if _, existed := before[c.cookie.Value]; existed || len(c.app.sessions) > 16 {
				t.Fatal("successful login did not issue a fresh, bounded session")
			}
			c.state("state", nil)
		})
	}
}
