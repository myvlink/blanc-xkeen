package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	panelOrigin = "https://192.168.1.1:9443"
	testFeed    = "vless://private-user@private-server.test:443?security=tls&sni=private-sni.test#🇩🇪 Берлин\n" +
		"vless://user-four@server-four.test:443?security=tls#🇫🇷 Париж\n" +
		"ss://unsupported#Отключён"
)

func testLAN() routerProfile {
	return routerProfile{Address: "192.168.1.1", Prefix: 24, Bridge: "br0", URL: panelOrigin}
}

type webClient struct {
	t      *testing.T
	app    *panel
	cookie *http.Cookie
}

func makePanel(t *testing.T) *webClient {
	t.Helper()
	m, _ := configFixture(t)
	writeConfigFile(t, filepath.Join(m.StateDir, "password"), randomToken()+"\n")
	app, err := newPanel(m, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	app.updates = &previewUpdates{app: app}
	return &webClient{t: t, app: app}
}

func (c *webClient) request(route string, body any) *http.Request {
	c.t.Helper()
	method := http.MethodPost
	if body == nil {
		method = http.MethodGet
	}
	b, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	r := httptest.NewRequest(method, c.app.origin+route, bytes.NewReader(b))
	r.RemoteAddr = c.app.lan.Addr().Next().Next().String() + ":50001"
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", c.app.origin)
	}
	return r
}

func (c *webClient) send(r *http.Request, status int) *httptest.ResponseRecorder {
	c.t.Helper()
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != status {
		c.t.Fatalf("%s: status %d (want %d), %s", r.URL.Path, w.Code, status, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		c.t.Fatal("missing no-store")
	}
	c.app.auth.Lock()
	access := c.app.panelAccess
	c.app.auth.Unlock()
	for _, secret := range []string{access.password, access.setupCode, ownerPassphrase, "private-user", "private-server", "private-sni", "server-four", "user-four", "secret-link", "vless://", "streamSettings", "outbound", "publicKey"} {
		if secret != "" && (strings.Contains(w.Body.String(), secret) || strings.Contains(w.Header().Get("Set-Cookie"), secret)) {
			c.t.Fatalf("secret in %s", r.URL.Path)
		}
	}
	return w
}

type clientState struct {
	Profile                         routerProfile
	HomeError                       string
	EmergencyOff, BootMismatch      bool
	Guard                           *GuardStatus
	ParametersChanged               bool
	Probe                           clientProbe
	Update                          updateState
	Active                          []string
	Unchanged                       bool
	Revision, Current               string
	Configured, Refreshable, Backup bool
	Locations                       []Location
}

func (c *webClient) state(route string, data any) clientState {
	c.t.Helper()
	w := c.send(c.request("/api/"+route, data), 200)
	if route == "login" {
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			c.t.Fatal("missing cookie")
		}
		c.cookie = cookies[0]
	}
	var s clientState
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Revision == "" || s.Locations == nil {
		c.t.Fatalf("invalid view: %s, %v", w.Body.String(), err)
	}
	return s
}

func (c *webClient) login() clientState {
	c.t.Helper()
	return c.state("login", map[string]string{"password": c.app.password})
}

func (s clientState) action() map[string]string {
	return map[string]string{"revision": s.Revision}
}

func (s clientState) choose(index int) map[string]string {
	m := s.action()
	m["id"] = s.Locations[index].ID
	return m
}

func (s clientState) source(text string) map[string]string {
	m := s.action()
	m["source"] = text
	return m
}

func TestPanelLANAndOrigin(t *testing.T) {
	c := makePanel(t)
	c.login()
	for _, addr := range []string{"127.0.0.1:80", "192.168.2.21:80", "192.168.10.1:80", "[::1]:80", "8.8.8.8:80", "invalid"} {
		for _, path := range []string{"/", "/api/state"} {
			r := c.request(path, nil)
			r.RemoteAddr = addr
			r.Header.Set("X-Forwarded-For", "192.168.1.3")
			c.send(r, 403)
		}
	}
	for _, path := range []string{"/", "/api/state"} {
		r := c.request(path, nil)
		r.Host = "other.test:9443"
		c.send(r, 403)
	}
	for _, origin := range []string{"", "https://other.test", "http://192.168.1.1:9443", "https://192.168.1.1", "null"} {
		r := c.request("/api/logout", struct{}{})
		r.Header.Set("Origin", origin)
		c.send(r, 403)
	}
	r := c.request("/api/logout", struct{}{})
	r.Header.Set("Content-Type", "text/plain")
	c.send(r, 415)
	c.send(c.request("/api/logout", nil), 405)
	c.send(c.request("/api/state", nil), 200)
}

func TestPanelSessionAndLogout(t *testing.T) {
	c := makePanel(t)
	for _, route := range []string{"import", "restore", "apply", "refresh", "logout"} {
		c.send(c.request("/api/"+route, struct{}{}), 401)
	}
	c.send(c.request("/api/state", nil), 401)
	s := c.login()
	if len(s.Locations) != 0 || s.Current != "" || s.Backup || !s.Configured || s.Refreshable {
		t.Fatalf("unexpected dashboard: %+v", s)
	}
	if !c.cookie.Secure || !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode || c.cookie.Value == c.app.password || len(c.cookie.Value) < 32 {
		t.Fatal("insecure cookie")
	}
	c.send(c.request("/api/logout", struct{}{}), 204)
	c.send(c.request("/api/state", nil), 401)
	c.login()
	c.app.sessions[c.cookie.Value] = time.Now().Add(-time.Hour)
	c.send(c.request("/api/state", nil), 401)
}

func TestPanelLimitsFailedLogins(t *testing.T) {
	c := makePanel(t)
	for range 5 {
		c.send(c.request("/api/login", map[string]string{"password": "private-user"}), 401)
	}
	r := c.request("/api/login", map[string]string{"password": c.app.password})
	c.send(r, 429)
	r = c.request("/api/login", map[string]string{"password": c.app.password})
	r.RemoteAddr = "192.168.1.34:8888"
	c.send(r, 200)
}

func TestPanelLiveLocationSelectionAndRollback(t *testing.T) {
	c := makePanel(t)
	m := c.app.config
	file := filepath.Join(m.Dir, outboundFile)
	start := c.login()
	next := c.state("import", start.source(testFeed))
	if len(next.Locations) != 3 || next.Locations[2].Reason == "" || next.Refreshable || next.Current != "" || next.Revision == start.Revision {
		t.Fatalf("unexpected import: %+v", next)
	}
	checkConfigFile(t, file, configOriginal)
	c.send(c.request("/api/refresh", next.action()), 400)
	c.send(c.request("/api/apply", next.choose(2)), 400)
	c.send(c.request("/api/apply", next.action()), 400)
	checkConfigFile(t, file, configOriginal)
	chosen := c.state("apply", next.choose(1))
	if chosen.Current != next.Locations[1].ID || !chosen.Backup {
		t.Fatal("selection not shown")
	}
	for _, route := range []string{"apply", "restore", "refresh", "import"} {
		c.send(c.request("/api/"+route, next.choose(0)), 409)
	}
	if c.state("state", nil).Current != chosen.Current {
		t.Fatal("stale selection succeeded")
	}
	restored := c.state("restore", chosen.action())
	if restored.Current != "" || restored.Backup || restored.Revision == next.Revision {
		t.Fatal("restore state")
	}
	checkConfigFile(t, file, configOriginal)

	// The BlancVPN generator includes optional empty fields and uses a different ordering.
	const external = `{"outbounds":[{"protocol":"vless","tag":"vless-reality","settings":{"vnext":[{"port":443,"address":"private-server.test","users":[{"id":"private-user","encryption":"none"}]}]},"streamSettings":{"security":"tls","network":"","tlsSettings":{"serverName":"private-sni.test","fingerprint":"","alpn":[],"allowInsecure":false,"show":false}}}]}`
	writeConfigFile(t, file, external)
	c.send(c.request("/api/apply", restored.choose(1)), 409)
	if current := c.state("state", nil); current.Current != next.Locations[0].ID {
		t.Fatal("failed to detect external change")
	}
	writeConfigFile(t, file, strings.Replace(external, `"allowInsecure":false`, `"allowInsecure":true`, 1))
	insecure := c.state("state", nil)
	if insecure.Current != "" || len(insecure.Active) != 0 {
		t.Fatal("TLS without certificate verification marked as the secure location")
	}
	secured := c.state("apply", insecure.choose(0))
	if secured.Unchanged || secured.Current != next.Locations[0].ID || !secured.Backup {
		t.Fatal("selecting secure TLS failed to replace insecure settings")
	}
	writeConfigFile(t, file, "{}")
	if current := c.state("state", nil); current.Current != "" || current.Configured || current.Backup {
		t.Fatal("invalid config shown as live")
	}
}

func TestPanelSingleOperation(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	started := make(chan struct{})
	resume := make(chan struct{})
	c.app.config.Test = func(string) error { close(started); <-resume; return nil }
	done := make(chan int, 1)
	r := c.request("/api/apply", s.choose(0))
	go func() {
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		done <- w.Code
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("apply did not start")
	}
	func() {
		defer close(resume)
		c.send(c.request("/api/apply", s.choose(1)), 423)
		c.send(c.request("/api/guard", s.guard(true)), 423)
		c.send(c.request("/api/import", s.source(testFeed)), 423)
	}()
	if <-done != 200 {
		t.Fatal("apply failed")
	}
	c.send(c.request("/api/apply", s.choose(1)), 409)
}

func TestPanelFeedRefreshAndPrivateFiles(t *testing.T) {
	c := makePanel(t)
	const link = "https://account.test/sub/secret-link"
	c.app.fetch = func(_ context.Context, source string) ([]Location, error) {
		if source != link {
			return nil, errors.New("wrong URL")
		}
		return parseFeed([]byte(testFeed))
	}
	s := c.state("import", c.login().source(link))
	if !s.Refreshable {
		t.Fatal("link not saved")
	}
	m := c.app.config
	resumed, err := newPanel(m, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	if resumed.password != c.app.password {
		t.Fatal("password changed")
	}
	if raw, err := base64.RawURLEncoding.DecodeString(resumed.password); err != nil || len(raw) != 24 {
		t.Fatal("password format")
	}
	c.app = resumed
	c.send(c.request("/api/state", nil), 401)
	again := c.login()
	if len(again.Locations) != 3 || !again.Refreshable {
		t.Fatal("lost persisted locations")
	}
	resumed.fetch = func(_ context.Context, source string) ([]Location, error) {
		if source != link {
			return nil, errors.New("wrong URL")
		}
		return parseFeed([]byte("vless://private-user@private-server.test:443?security=tls#Осло"))
	}
	refreshed := c.state("refresh", again.action())
	if len(refreshed.Locations) != 1 || refreshed.Locations[0].Name != "Осло" {
		t.Fatal("refresh failed")
	}
	checkConfigFile(t, filepath.Join(m.Dir, outboundFile), configOriginal)
	c.state("apply", refreshed.choose(0))
	files, err := os.ReadDir(m.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe %s", file.Name())
		}
	}
}

func TestPanelErrorsKeepStateAndHideInput(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	for _, source := range []string{"", "private-user", "https://127.0.0.1/secret-link"} {
		c.send(c.request("/api/import", s.source(source)), 400)
	}
	w := c.send(c.request("/api/import", s.source("https://xkeen.blancvpn.tools/#config")), 400)
	if !strings.Contains(w.Body.String(), "кабинет") {
		t.Fatal("expected generator URL hint")
	}
	c.send(c.request("/api/import", s.source(strings.Repeat("a", maxFeedBytes+1))), 413)
	c.send(c.request("/api/import", map[string]string{"bad": "private-user"}), 400)
	c.app.config.Test = func(string) error { return errors.New("private-user") }
	c.send(c.request("/api/apply", s.choose(0)), 422)
	if c.state("state", nil).Revision != s.Revision {
		t.Fatal("state changed on error")
	}
	checkConfigFile(t, filepath.Join(c.app.config.Dir, outboundFile), configOriginal)
}

func TestPanelTLSIdentity(t *testing.T) {
	dir := t.TempDir()
	first, err := certificate(dir, testLAN().Address)
	if err != nil {
		t.Fatal(err)
	}
	second, err := certificate(dir, testLAN().Address)
	if err != nil || !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("identity changed")
	}
	cert, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil || cert.VerifyHostname("192.168.1.1") != nil || cert.VerifyHostname("192.168.1.2") == nil {
		t.Fatal("wrong certificate")
	}
	if d := cert.NotAfter.Sub(cert.NotBefore); d != 800*24*time.Hour {
		t.Fatalf("new panel certificate is valid for %v, want 800 days including backdating", d)
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe TLS file", name)
		}
	}
}

func TestPanelTLSUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name  string
		days  int
		renew bool
	}{
		{"legacy five year certificate", 1827, true},
		{"one day over limit", 826, true},
		{"last compatible day", 825, false},
		{"existing short certificate", 365, false},
		{"expiring soon", 25, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			first, err := certificate(dir, testLAN().Address)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate the certificate on disk before a service upgrade.
			template := *first.Leaf
			template.NotBefore = time.Now().Add(-24 * time.Hour)
			template.NotAfter = template.NotBefore.Add(time.Duration(tc.days) * 24 * time.Hour)
			previous, err := x509.CreateCertificate(rand.Reader, &template, &template, template.PublicKey, first.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "cert.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: previous}), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := certificate(dir, testLAN().Address)
			if err != nil {
				t.Fatal(err)
			}
			if changed := !bytes.Equal(got.Certificate[0], previous); changed != tc.renew {
				t.Fatalf("certificate replaced = %t, expected %t", changed, tc.renew)
			}
			if !bytes.Equal(first.Leaf.RawSubjectPublicKeyInfo, got.Leaf.RawSubjectPublicKeyInfo) {
				t.Fatal("panel key changed during certificate migration")
			}
			if got.Leaf.VerifyHostname(testLAN().Address) != nil || got.Leaf.NotAfter.Sub(got.Leaf.NotBefore) > 825*24*time.Hour {
				t.Fatal("renewal failed to produce a compatible panel certificate")
			}
			restarted, err := certificate(dir, testLAN().Address)
			if err != nil || !bytes.Equal(got.Certificate[0], restarted.Certificate[0]) {
				t.Fatal("service restart changed the renewed certificate")
			}
		})
	}
}

func previewClient(t *testing.T) *webClient {
	t.Helper()
	m, _ := configFixture(t)
	if os.Getenv("BLANC_PREVIEW_SETUP") == "1" {
		writeConfigFile(t, filepath.Join(m.StateDir, "setup-code"), "demo-setup-code-for-preview-only\n")
	} else {
		verifier, err := passwordVerifier("demo-test-only")
		if err != nil {
			t.Fatal(err)
		}
		writeConfigFile(t, filepath.Join(m.StateDir, "password"), verifier+"\n")
	}
	c := ownerClient(t, m)
	previewProbes(t, c.app)
	return c
}

func TestOwnerPreviewModes(t *testing.T) {
	t.Setenv("BLANC_PREVIEW_SETUP", "0")
	c := previewClient(t)
	c.state("login", map[string]string{"password": "demo-test-only"})
	c.send(c.request(passwordPath, ownerRequest(passwordPath, "demo-test-only", ownerPassphrase)), 204)
	t.Setenv("BLANC_PREVIEW_SETUP", "1")
	c = previewClient(t)
	assertSetupState(t, c, true)
	c.send(c.request(setupPath, ownerRequest(setupPath, "demo-setup-code-for-preview-only", ownerPassphrase)), 204)
	c.state("login", map[string]string{"password": ownerPassphrase})
}

func TestPreview(t *testing.T) {
	if os.Getenv("BLANC_PREVIEW") != "1" {
		t.Skip("set BLANC_PREVIEW=1 for local UI preview")
	}
	c := previewClient(t)
	c.app.host = "127.0.0.1:19443"
	c.app.lan = netip.MustParsePrefix("127.0.0.1/32")
	c.app.origin = "http://" + c.app.host
	srv := panelServer(c.app)
	t.Log(c.app.origin)
	t.Fatal(srv.ListenAndServe())
}

func TestPanelEmbeddedAssets(t *testing.T) {
	c := makePanel(t)
	for path, mime := range map[string]string{"/": "text/html", "/app.js": "text/javascript", "/style.css": "text/css", "/mark.svg": "image/svg+xml", "/alps.svg": "image/svg+xml"} {
		w := c.send(c.request(path, nil), 200)
		if w.Body.Len() == 0 || !strings.HasPrefix(w.Header().Get("Content-Type"), mime) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("dangerous or missing asset %s", path)
		}
	}
	for _, path := range []string{"/password", "/subscription.json", "/web/../key.pem", "/api/source"} {
		c.send(c.request(path, nil), 404)
	}
}

// Fetch sends a null Origin for same-origin POSTs under no-referrer (Fetch §3.2).
func TestPanelLoginCanSendSameOrigin(t *testing.T) {
	c := makePanel(t)
	page := c.send(c.request("/", nil), 200)
	if page.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatal("login requires a non-null same-site Origin and no third-party referrer")
	}
}

func TestPanelRemoteSecretsInNamesAndErrors(t *testing.T) {
	c := makePanel(t)
	s := c.login()
	const source = "https://private-server.test/account/secret-link?token=private-user"
	c.app.fetch = func(context.Context, string) ([]Location, error) {
		return parseFeed([]byte("vless://other@example.test:443?security=tls#secret-link\n" +
			"vless://other@example.test:443?security=tls#Node-private-user\n" +
			"vless://other@example.test:443?security=tls#private-server.test\n" +
			"vless://other@example.test:443?security=tls#Берлин"))
	}
	imported := c.state("import", s.source(source))
	if imported.Locations[3].Name != "Берлин" {
		t.Fatal("normal name replaced")
	}
	c.app.fetch = func(context.Context, string) ([]Location, error) { return nil, errors.New("GET failed: " + source) }
	c.send(c.request("/api/refresh", imported.action()), 400)
	if c.state("state", nil).Revision != imported.Revision {
		t.Fatal("stale on failed refresh")
	}
}

func TestPanelRefusedSaveKeepsPreviousFeed(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	path := c.app.stateFile()
	if err := os.Rename(path, path+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	c.send(c.request("/api/import", s.source("vless://server@fake.test:443?security=tls#Осло")), 400)
	after := c.state("state", nil)
	if after.Revision != s.Revision || len(after.Locations) != 3 || after.Locations[0].Name != s.Locations[0].Name {
		t.Fatal("failed update changed active state")
	}
	if _, err := newPanel(c.app.config, testLAN()); err == nil {
		t.Fatal("invalid state silently accepted")
	}
}

func TestPanelRejectsCorruptData(t *testing.T) {
	c := makePanel(t)
	path := c.app.stateFile()
	for _, data := range []string{"{", "{}", "{\"nodes\":[{}]}"} {
		writeConfigFile(t, path, data)
		if _, err := newPanel(c.app.config, testLAN()); err == nil {
			t.Fatal("corrupt data accepted")
		}
		checkConfigFile(t, path, data)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	pass := filepath.Join(c.app.config.StateDir, "password")
	if err := os.Chmod(pass, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := newPanel(c.app.config, testLAN()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(pass); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("password left readable")
	}
	writeConfigFile(t, pass, "")
	if _, err := newPanel(c.app.config, testLAN()); err == nil {
		t.Fatal("empty password allowed")
	}
}

func TestPanelDistinguishesAccountAndTransport(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const link = "vless://private-user@private-server.test:443?security=reality&sni=private-sni.test&pbk=" + key
	c := makePanel(t)
	s := c.state("import", c.login().source(link+"&sid=ee#Другой\n"+link+"#Основной"))
	currentFile := filepath.Join(c.app.config.Dir, outboundFile)
	writeConfigFile(t, currentFile, `{"outbounds":[{"protocol":"vless","tag":"vless-reality","settings":{"vnext":[{"port":443,"address":"private-server.test","users":[{"id":"private-user"}]}]},"streamSettings":{"security":"reality","network":"raw","tlsSettings":{"allowInsecure":true},"realitySettings":{"serverName":"private-sni.test","publicKey":"`+key+`"}}}]}`)
	if c.state("state", nil).Current != s.Locations[1].ID {
		t.Fatal("wrong reality settings match")
	}
	text := "vless://private-user@private-server.test:443?security=tls&type=ws&path=%2Ffoo&host=host.test#WS\n" +
		"vless://private-user@private-server.test:443?security=tls&type=xhttp#XHTTP\n" +
		"vless://private-user@private-server.test:443?security=tls&type=grpc&serviceName=svc#RPC"
	s = c.state("import", c.state("state", nil).source(text))
	for i := range s.Locations {
		s = c.state("apply", s.choose(i))
		if s.Current != s.Locations[i].ID {
			t.Fatal("wrong transport selected")
		}
	}
}

func TestPanelLoopbackTLS(t *testing.T) {
	c := makePanel(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	c.app.lan = netip.MustParsePrefix("127.0.0.1/32")
	server := panelServer(c.app)
	identity, err := certificate(c.app.config.StateDir, testLAN().Address)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.Certificates = []tls.Certificate{identity}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(lanListener{listener, c.app.lan}, "", "") }()
	defer func() {
		server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(identity.Leaf)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "192.168.1.1"}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	body, _ := json.Marshal(map[string]string{"password": c.app.password})
	req, err := http.NewRequest("POST", "https://"+listener.Addr().String()+"/api/login", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "192.168.1.1:9443"
	req.Header.Set("Origin", panelOrigin)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || len(res.Cookies()) != 1 || !res.Cookies()[0].Secure {
		t.Fatal("secure login failed")
	}
}

func TestPanelFiltersPrivateQueryKeys(t *testing.T) {
	for _, query := range []string{"?secret-link", "?secret-link=", "?one=safe&secret-link=&two=other", "?secret%2Dlink", "?secret-link=other"} {
		t.Run(query, func(t *testing.T) {
			c := makePanel(t)
			s := c.login()
			c.app.fetch = func(context.Context, string) ([]Location, error) {
				return parseFeed([]byte("vless://other@example.test:443?security=tls#Берлин-secret-link\n" +
					"vless://other@example.test:443?security=tls#Париж"))
			}
			imported := c.state("import", s.source("https://feed.example/sub"+query))
			if len(imported.Locations) != 2 || imported.Locations[0].Name != "Сервер №1" || imported.Locations[1].Name != "Париж" {
				t.Fatal("failed to filter query key or removed normal labels")
			}
			c.state("refresh", imported.action())
		})
	}
}

func TestPanelPreviouslySavedQueryToken(t *testing.T) {
	c := makePanel(t)
	writeConfigFile(t, c.app.stateFile(), `{"source":"https://feed.example/path?secret-link","nodes":[{"name":"Berlin-secret-link","id":"the-id","reason":"unsupported"}]}`)
	resumed, err := newPanel(c.app.config, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	c.app = resumed
	if got := c.login().Locations[0].Name; got != "Сервер №1" {
		t.Fatal("stored token still visible")
	}
}

func TestPanelMasksStoredTransportTokensWithoutRewriting(t *testing.T) {
	c := makePanel(t)
	const saved = `{"nodes":[
		{"id":"a","name":"Node-AsDfGh","reason":"unsupported"},
		{"id":"b","name":"Berlin / WS","network":"ws","security":"tls","params":{"streamSettings":{"wsSettings":{"path":"/ws/asdfgh"}}}},
		{"id":"c","name":"Node-QwErTy","params":{"streamSettings":{"grpcSettings":{"serviceName":"qwerty"}}}},
		{"id":"d","name":"Node-ZxCvBn","params":{"streamSettings":{"xhttpSettings":{"path":"/api?id=zxcvbn"}}}},
		{"id":"e","name":"Node-AbCdEf","params":{"streamSettings":{"realitySettings":{"spiderX":"/abcdef/"}}}}
	]}`
	writeConfigFile(t, c.app.stateFile(), saved)
	resumed, err := newPanel(c.app.config, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	c.app = resumed
	nodes := c.login().Locations
	if len(nodes) != 5 || nodes[0].Name != "Сервер №1" || nodes[1].Name != "Berlin / WS" ||
		nodes[2].Name != "Сервер №3" || nodes[3].Name != "Сервер №4" || nodes[4].Name != "Сервер №5" {
		t.Fatal("stored transport credentials leaked or usable names were removed")
	}
	checkConfigFile(t, c.app.stateFile(), saved)
}

func TestPanelAllEquivalentLocationsAreCurrent(t *testing.T) {
	c := makePanel(t)
	const feed = "vless://account@example.test:443?security=tls#Берлин\n" +
		"vless://account@example.test:443?security=tls&type=raw#Берлин-2\n" +
		"vless://account@example.test:443?security=tls&type=raw#Берлин-2\n" +
		"vless://another@example.test:443?security=tls#Париж"
	s := c.state("import", c.login().source(feed))
	if len(s.Locations) != 4 || len(s.Active) != 0 || s.Locations[1].ID == s.Locations[2].ID {
		t.Fatal("duplicate records lost during import")
	}
	chosen := c.state("apply", s.choose(1))
	if len(chosen.Active) != 3 || len(chosen.Locations) != 4 || chosen.Unchanged || !chosen.Backup {
		t.Fatalf("active aliases: %d", len(chosen.Active))
	}
	for i, id := range chosen.Active {
		if id != s.Locations[i].ID {
			t.Fatal("incorrect active set")
		}
	}
	for i := range 3 {
		same := c.state("apply", chosen.choose(i))
		if !same.Unchanged || same.Revision != chosen.Revision || len(same.Active) != 3 || !same.Backup {
			t.Fatalf("existing location %d reported as a switch", i)
		}
	}
	switched := c.state("apply", chosen.choose(3))
	if switched.Unchanged || len(switched.Active) != 1 || switched.Active[0] != s.Locations[3].ID || switched.Revision == chosen.Revision {
		t.Fatal("switch to distinct account failed")
	}
	restored := c.state("restore", switched.action())
	if len(restored.Active) != 3 || len(restored.Locations) != 4 || restored.Unchanged {
		t.Fatal("lost duplicates after restore")
	}
}

func TestPanelSelectingEquivalentLocationPreservesOriginalFile(t *testing.T) {
	c := makePanel(t)
	path := filepath.Join(c.app.config.Dir, outboundFile)
	const data = `{"outbounds":[{"tag":"vless-reality","protocol":"vless","settings":{"vnext":[{"address":"node.test","port":443,"users":[{"id":"acct"}]}]},"streamSettings":{"security":"tls","network":"raw"}}]}`
	writeConfigFile(t, path, data)
	s := c.state("import", c.login().source("vless://acct@node.test:443?security=tls#A\nvless://acct@node.test:443?security=tls#B"))
	repeated := c.state("apply", s.choose(1))
	checkConfigFile(t, path, data)
	if !repeated.Unchanged || repeated.Backup || repeated.Revision != s.Revision {
		t.Fatal("duplicate replaced generator file")
	}
}
