package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	updateCheck   = "/api/update/check"
	updateInstall = "/api/update/install"
	updateStatus  = "/api/update"
)

func (c *webClient) updateStatus() updateState {
	c.t.Helper()
	w := c.send(c.request(updateStatus, nil), 200)
	var s updateState
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Installed == "" || strings.Contains(w.Body.String(), "locations") {
		c.t.Fatalf("invalid progress response: %s, %v", w.Body.String(), err)
	}
	return s
}

func (s clientState) install() map[string]any {
	return map[string]any{"revision": s.Revision, "id": s.Update.ID, "confirm": true}
}

func TestPanelUpdateAccess(t *testing.T) {
	c := makePanel(t)
	c.send(c.request(updateStatus, nil), 401)
	for _, path := range []string{updateCheck, updateInstall} {
		c.send(c.request(path, struct{}{}), 401)
	}
	s := c.login()
	if s.Update != (updateState{Installed: packageVersion}) {
		t.Fatalf("missing version or unsolicited check at login: %+v", s.Update)
	}
	c.send(c.request(updateStatus, s.action()), 405)
	for _, path := range []string{updateCheck, updateInstall} {
		c.send(c.request(path, nil), 405)
		for _, origin := range []string{"", "null", "https://other.test"} {
			r := c.request(path, s.action())
			r.Header.Del("Origin")
			if origin != "" {
				r.Header.Add("Origin", origin)
			}
			c.send(r, 403)
		}
		r := c.request(path, s.action())
		r.Header.Add("Origin", panelOrigin)
		c.send(r, 403)
		r = c.request(path, s.action())
		r.Host = "other.test"
		c.send(r, 403)
		r = c.request(path, s.action())
		r.RemoteAddr = "192.0.2.1:1234"
		c.send(r, 403)
		r = c.request(path, s.action())
		r.Header.Set("Content-Type", "text/plain")
		c.send(r, 415)
	}
	g := c.app.config.Guard.(*simulatedGuard)
	reads := g.reads
	if c.updateStatus() != s.Update || g.reads != reads {
		t.Fatal("status polling lost the version or inspected the firewall")
	}
	c.send(c.request("/api/logout", struct{}{}), 204)
	c.send(c.request(updateStatus, nil), 401)
}

func TestPanelUpdateStrictFields(t *testing.T) {
	c := makePanel(t)
	s := c.login()
	rev := `"revision":"` + s.Revision + `"`
	for path, fields := range map[string]string{
		updateCheck: rev, updateInstall: rev + `,"id":"x","confirm":true`,
	} {
		for _, extra := range []string{`"url":"https://example.test"`, `"source":"x"`, `"path":"/tmp/a"`,
			`"command":"opkg"`, `"password":"private-user"`, `"enabled":true`, rev, `"Revision":"another"`, `"id":"y"`, `"confirm":false`} {
			c.send(c.request(path, json.RawMessage("{"+fields+","+extra+"}")), 400)
		}
		c.send(c.request(path+"?url=example", json.RawMessage("{"+fields+"}")), 400)
		r := c.request(path, s.action())
		r.Body = io.NopCloser(strings.NewReader("{" + fields + "}{}"))
		c.send(r, 400)
		c.send(c.request(path, map[string]string{"revision": strings.Repeat("x", 4097)}), 413)
	}
	for _, body := range []string{`{}`, `null`, `{"revision":null}`, `{"revision":""}`, `{"revision":4}`, `{"Revision":"old"}`} {
		c.send(c.request(updateCheck, json.RawMessage(body)), 400)
	}
	for _, body := range []string{`"id":"x"`, `"confirm":true`, `"id":"x","confirm":false`,
		`"id":"x","confirm":null`, `"id":null,"confirm":true`, `"id":"","confirm":true`,
		`"id":"x","Confirm":true`, `"id":"x","confirm":"yes"`} {
		c.send(c.request(updateInstall, json.RawMessage("{"+rev+","+body+"}")), 400)
	}
}

func updatePanel(t *testing.T) (*webClient, *workerFixture) {
	t.Helper()
	c, w := makePanel(t), testUpdater(t)
	c.app.updates = w.u
	return c, w
}

func TestPanelUpdateManualCheckAndRevision(t *testing.T) {
	c, w := updatePanel(t)
	start := c.login()
	s := c.state("import", start.source(testFeed))
	if now := c.state("state", nil); now.Update.Checked || c.updateStatus().Checked || len(w.f.requests) != 0 {
		t.Fatal("ordinary use performed a release check")
	}
	c.send(c.request(updateCheck, start.action()), 409)
	if len(w.f.requests) != 0 {
		t.Fatal("checked from a stale tab")
	}
	w.f.change = func(url string, r *http.Response) {
		if url == fixtureLatest {
			c.send(c.request(updateCheck, s.action()), 423)
			c.send(c.request("/api/probe", s.action()), 423)
			c.send(c.request("/api/import", s.source(testFeed)), 423)
		}
	}
	offered := c.state("update/check", s.action())
	u := offered.Update
	if offered.Revision != s.Revision || u.Installed != packageVersion || !u.Checked ||
		u.Available != fixtureNext || u.ID == "" || len(w.f.requests) != 3 {
		t.Fatalf("wrong offer: %+v, requests: %v", u, w.f.requests)
	}
	if c.updateStatus().ID != "" || c.state("state", nil).Update != u || len(w.f.requests) != 3 {
		t.Fatal("passive read leaked, replaced or rechecked offer")
	}
	next := c.state("update/check", s.action())
	if next.Update.ID == u.ID || next.Update.ID == "" {
		t.Fatal("reused the offer ID")
	}
	c.send(c.request(updateInstall, offered.install()), 409)
	w.u.expires = time.Now().Add(-time.Minute)
	c.send(c.request(updateInstall, next.install()), 409)
	w.f.release["tag_name"] = "v1.5.0"
	current := c.state("update/check", s.action())
	if current.Update != (updateState{Installed: packageVersion, Checked: true}) {
		t.Fatalf("mistook current version for an offer: %+v", current.Update)
	}
}

func TestPanelUpdateInvalidatesDriftedOffer(t *testing.T) {
	c, _ := updatePanel(t)
	s := c.state("update/check", c.login().action())
	g := c.app.config.Guard.(*simulatedGuard)
	g.status = GuardStatus{Active: true, Enabled: true}
	c.send(c.request(updateInstall, s.install()), 409)
	g.status = GuardStatus{}
	if restored := c.state("state", nil); restored.Update.ID != "" || restored.Update.Checked {
		t.Fatal("offer reappeared after state drift")
	}
	c.send(c.request(updateInstall, s.install()), 409)
}

func TestPanelUpdateInstallConflictsAndRestart(t *testing.T) {
	c, w := updatePanel(t)
	s := c.state("update/check", c.login().action())
	var worker *os.File
	w.u.launch = func(lock *os.File, req updateRequest) error {
		if worker != nil || req.Offer.Version != fixtureNext || req.Home.Address != testLAN().Address {
			t.Fatal("duplicate worker or changed target")
		}
		fd, err := syscall.Dup(int(lock.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		worker = os.NewFile(uintptr(fd), "worker lock")
		t.Cleanup(func() { worker.Close() })
		return nil
	}
	c.send(c.request(updateInstall, map[string]any{"revision": s.Revision, "id": s.Update.ID, "confirm": false}), 400)
	c.send(c.request(updateInstall, map[string]any{"revision": s.Revision, "id": "unknown", "confirm": true}), 409)
	response := c.send(c.request(updateInstall, s.install()), 202)
	var started clientState
	if json.Unmarshal(response.Body.Bytes(), &started) != nil || started.Revision == "" || !started.Update.Installing ||
		started.Update.ID != "" || started.Update.Target != fixtureNext || worker == nil {
		t.Fatalf("missing install state: %s", response.Body.String())
	}
	c.send(c.request(updateInstall, s.install()), 423)
	c.send(c.request("/api/logout", struct{}{}), 204)

	restarted, err := newPanel(c.app.config, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	restarted.updates = &panelUpdater{system: w.u.system}
	c.app = restarted
	c.send(c.request(updateStatus, nil), 401)
	live := c.login()
	if live.Update != started.Update || c.updateStatus() != started.Update {
		t.Fatal("lost active install after restart")
	}
	c.send(c.request(updateCheck, live.action()), 423)
	c.send(c.request(updateInstall, s.install()), 423)
	for _, action := range []string{"refresh", "import", "apply", "restore", "probe", "probe/stop"} {
		c.send(c.request("/api/"+action, live.action()), 423)
	}
	for _, action := range []string{"guard", "boot"} {
		c.send(c.request("/api/"+action, live.guard(true)), 423)
	}
	if len(w.f.requests) != 3 {
		t.Fatal("a second check contacted GitHub")
	}
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	if got := c.updateStatus(); got.Installing || got.Result != "failed" || got.Error == "" {
		t.Fatalf("missed interrupted worker: %+v", got)
	}
	if again := c.login(); again.Update.Result != "failed" {
		t.Fatal("lost interrupted outcome after login")
	}
	c.send(c.request(updateInstall, s.install()), 409)
	c.send(c.request("/api/import", live.source(testFeed)), 200)
}

func TestPanelUpdateProbeHomeAndShutdown(t *testing.T) {
	c, w := updatePanel(t)
	c.app.measure = func(ctx context.Context, _ []Location, _ func(ProbeResult)) error {
		<-ctx.Done()
		return ctx.Err()
	}
	s := c.state("import", c.login().source(testFeed))
	live := c.state("probe", s.action())
	defer c.app.job.stop()
	try := func(view clientState, status int) {
		t.Helper()
		view.Update.ID = "stale"
		c.send(c.request(updateCheck, view.action()), status)
		c.send(c.request(updateInstall, view.install()), status)
	}
	try(live, 423)
	c.state("probe/stop", live.action())
	g := c.app.config.Guard.(*simulatedGuard)
	g.profile.Bridge = "br9"
	try(c.state("state", nil), 422)
	g.profile.Bridge = testLAN().Bridge
	c.app.closing = true
	try(c.state("state", nil), 503)
	if len(w.f.requests) != 0 {
		t.Fatal("rejected check contacted GitHub")
	}
}

type brokenUpdates struct{ panelUpdates }

func (brokenUpdates) Check(context.Context, string) error { return errors.New("private-server") }

func TestPanelUpdateSafeErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*webClient, *workerFixture)
		status int
		want   error
	}{
		{"offline", func(_ *webClient, w *workerFixture) {
			w.f.change = func(_ string, r *http.Response) { r.StatusCode = 0 }
		}, 502, errReleaseUnavailable},
		{"limit", func(_ *webClient, w *workerFixture) {
			w.f.change = func(_ string, r *http.Response) { r.StatusCode = 429 }
		}, 429, errReleaseRateLimit},
		{"signature", func(_ *webClient, w *workerFixture) { w.f.signature[0]++ }, 422, errReleaseSignature},
		{"metadata", func(_ *webClient, w *workerFixture) { w.f.release["draft"] = true }, 422, errReleaseInvalid},
		{"local", func(_ *webClient, w *workerFixture) { w.ca = "" }, 422, errUpdateLocal},
		{"storage", func(c *webClient, w *workerFixture) {
			if err := os.WriteFile(w.dir(), nil, 0600); err != nil {
				c.t.Fatal(err)
			}
		}, 503, errUpdateState},
		{"unknown", func(c *webClient, _ *workerFixture) { c.app.updates = brokenUpdates{c.app.updates} }, 503, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, w := updatePanel(t)
			s := c.login()
			tc.setup(c, w)
			response := c.send(c.request(updateCheck, s.action()), tc.status)
			var failure struct{ Error string }
			if json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error == "" ||
				tc.want != nil && failure.Error != tc.want.Error() {
				t.Fatalf("unsafe or missing diagnostic: %s", response.Body.String())
			}
			view := c.state("state", nil)
			if view.Update.Checked || view.Update.ID != "" || view.Update.Unavailable != (tc.name == "storage") {
				t.Fatalf("error shown as valid check: %+v", view.Update)
			}
			c.state("import", view.source(testFeed))
		})
	}
}

func TestPanelUpdateLaunchFailureConsumesOffer(t *testing.T) {
	c, w := updatePanel(t)
	s := c.state("update/check", c.login().action())
	w.u.launch = func(*os.File, updateRequest) error { return errors.New("private-server") }
	c.send(c.request(updateInstall, s.install()), 503)
	c.send(c.request(updateInstall, s.install()), 409)
	if got := c.updateStatus(); got.Result != "failed" || got.Error != errUpdateLaunch.Error() {
		t.Fatalf("launch failure: %+v", got)
	}
}

func TestPanelUpdatePreviewOffline(t *testing.T) {
	t.Setenv("BLANC_PREVIEW_FEED", "1")
	c := makePanel(t)
	c.app.updates = brokenUpdates{c.app.updates}
	previewProbes(t, c.app)
	s := c.login()
	if s.Update.Installed != packageVersion || s.Update.Checked || len(s.Locations) == 0 {
		t.Fatalf("unexpected preview at login: %+v", s.Update)
	}
	offer := c.state("update/check", s.action())
	if !offer.Update.Checked || offer.Update.Available == "" || offer.Update.ID == "" {
		t.Fatalf("no preview offer: %+v", offer.Update)
	}
	c.send(c.request(updateInstall, offer.install()), 202)
	c.send(c.request(updateStatus, nil), 401)
	if again := c.login(); !again.Update.Installing || again.Update.Target != offer.Update.Available || len(again.Locations) != len(s.Locations) {
		t.Fatalf("wrong simulated restart: %+v", again.Update)
	}
	c.app.updates.(*previewUpdates).ready = time.Now().Add(-time.Second)
	if done := c.updateStatus(); done.Result != "updated" || done.Installed != offer.Update.Available {
		t.Fatalf("missing preview result: %+v", done)
	}
	if checked := c.state("update/check", s.action()); !checked.Update.Checked || checked.Update.ID != "" {
		t.Fatal("offered preview twice")
	}
}
