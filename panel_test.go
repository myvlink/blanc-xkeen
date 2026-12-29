package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clientProbe struct {
	ID                    string
	Running, Stopped      bool
	Total, Done           int
	StartedAt, FinishedAt time.Time
	Results               []ProbeResult
	Error                 string
}

func (c *webClient) probe() clientProbe {
	c.t.Helper()
	w := c.send(c.request("/api/probe", nil), 200)
	var s clientProbe
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Results == nil || strings.Contains(w.Body.String(), "locations") {
		c.t.Fatalf("invalid progress snapshot: %s, %v", w.Body.String(), err)
	}
	return s
}

func TestPanelProbeAccess(t *testing.T) {
	c := makePanel(t)
	c.send(c.request("/api/probe", nil), 401)
	for _, path := range []string{"/api/probe", "/api/probe/stop"} {
		c.send(c.request(path, struct{}{}), 401)
	}
	s := c.login()
	for _, path := range []string{"/api/probe", "/api/probe/stop"} {
		r := c.request(path, s.action())
		r.Header.Del("Origin")
		c.send(r, 403)
		r = c.request(path, s.action())
		r.Header.Set("Content-Type", "text/plain")
		c.send(r, 415)
		r = c.request(path, s.action())
		r.Host = "other.test"
		c.send(r, 403)
		c.send(c.request(path, map[string]string{"revision": "stale"}), 409)
	}
	c.send(c.request("/api/probe/stop", nil), 405)
	c.send(c.request("/api/probe", s.action()), 400)
	if p := c.probe(); p.Running || p.ID != "" || p.Done != 0 || p.Total != 0 {
		t.Fatalf("unexpected progress with empty subscription: %+v", p)
	}
}

func (c *webClient) waitProbe(finished func(clientProbe) bool) clientProbe {
	c.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := c.probe()
		if finished(s) {
			return s
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("no progress: %+v", s)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPanelProbeConflictAndStop(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	stopping, release := make(chan struct{}), make(chan struct{})
	c.app.measure = func(ctx context.Context, locations []Location, emit func(ProbeResult)) error {
		emit(ProbeResult{ID: locations[0].ID, Status: "ok", MS: 235})
		<-ctx.Done()
		close(stopping)
		<-release
		return ctx.Err()
	}
	start := c.state("probe", s.action())
	if start.Revision == s.Revision || start.Probe.ID == "" || !start.Probe.Running || start.Probe.StartedAt.IsZero() || start.Probe.Total != 3 {
		t.Fatalf("start: %+v", start)
	}
	c.waitProbe(func(p clientProbe) bool { return p.Done == 1 })
	live := c.state("state", nil)
	if !live.Probe.Running || live.Probe.ID != start.Probe.ID || live.Probe.Done != 1 || live.Probe.Results[0].MS != 235 || live.Current != s.Current {
		t.Fatalf("running state: %+v", live)
	}
	for _, action := range []string{"apply", "restore", "import", "refresh", "probe"} {
		c.send(c.request("/api/"+action, live.choose(1)), 423)
	}
	c.send(c.request("/api/probe/stop", s.action()), 409)
	c.send(c.request("/api/guard", live.guard(true)), 423)

	r := c.request("/api/probe/stop", live.action())
	response := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		response <- w
	}()
	select {
	case <-stopping:
	case <-time.After(2 * time.Second):
		t.Fatal("probe was not cancelled")
	}
	select {
	case <-response:
		t.Fatal("stop returned before worker exit")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case w := <-response:
		var stopped clientState
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &stopped) != nil || stopped.Probe.Running || !stopped.Probe.Stopped || stopped.Probe.Done != 1 || stopped.Probe.Error != "" || stopped.Probe.FinishedAt.IsZero() {
			t.Fatalf("stop response: %s", w.Body.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stop blocked after worker exit")
	}
	checkConfigFile(t, filepath.Join(c.app.config.Dir, outboundFile), configOriginal)
	repeat := c.state("probe/stop", live.action())
	if repeat.Probe.ID != start.Probe.ID || repeat.Revision != live.Revision || !repeat.Probe.Stopped {
		t.Fatalf("second stop changed state: %+v", repeat)
	}
}

func TestPanelProbeSnapshotLifecycle(t *testing.T) {
	c := makePanel(t)
	c.app.fetch = func(_ context.Context, source string) ([]Location, error) {
		if source == "" {
			return nil, errors.New("empty")
		}
		return parseFeed([]byte(testFeed))
	}
	s := c.state("import", c.login().source("https://example.test/secret-link"))
	c.app.measure = func(_ context.Context, locations []Location, emit func(ProbeResult)) error {
		emit(ProbeResult{ID: "private-user", Status: "ok", MS: 1})
		emit(ProbeResult{ID: locations[0].ID, Status: "private-sni"})
		emit(ProbeResult{ID: locations[0].ID, Status: "ok", MS: 196, HTTPCode: 403, Challenge: true})
		emit(ProbeResult{ID: locations[0].ID, Status: "failed"})
		var wg sync.WaitGroup
		wg.Go(func() { emit(ProbeResult{ID: locations[1].ID, Status: "failed"}) })
		wg.Go(func() { emit(ProbeResult{ID: locations[2].ID, Status: "unsupported"}) })
		wg.Wait()
		return errors.New("private-server")
	}
	start := c.state("probe", s.action())
	p := c.waitProbe(func(p clientProbe) bool { return !p.Running })
	if p.ID == "" || p.ID != start.Probe.ID || p.Error == "" || p.Stopped || p.Done != 3 || len(p.Results) != 3 || p.Results[0].MS != 196 || p.Results[0].HTTPCode != 403 || !p.Results[0].Challenge || p.Results[0].ID != s.Locations[0].ID || p.FinishedAt.Before(p.StartedAt) {
		t.Fatalf("completed run: %+v", p)
	}
	c.send(c.request("/api/logout", struct{}{}), 204)
	again := c.login()
	chosen := c.state("apply", again.choose(0))
	restored := c.state("restore", chosen.action())
	c.send(c.request("/api/import", restored.source("")), 400)
	for _, view := range []clientState{again, chosen, restored, c.state("state", nil)} {
		if view.Probe.ID != p.ID || view.Probe.Done != 3 || view.Probe.Results[0].MS != 196 {
			t.Fatalf("lost in-memory results: %+v", view)
		}
	}
	other, err := newPanel(c.app.config, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	resumed := (&webClient{t: t, app: other}).login()
	if resumed.Probe.ID != "" || len(resumed.Probe.Results) > 0 || len(resumed.Locations) != 3 {
		t.Fatal("probe persisted to disk or lost feed")
	}
	c.app.measure = func(_ context.Context, locations []Location, emit func(ProbeResult)) error {
		for _, l := range locations {
			emit(ProbeResult{ID: l.ID, Status: "failed"})
		}
		return nil
	}
	next := c.state("probe", restored.action())
	fresh := c.waitProbe(func(p clientProbe) bool { return !p.Running })
	if fresh.ID == p.ID || fresh.Done != 3 || fresh.Error != "" || fresh.Results[0].MS != 0 {
		t.Fatalf("stale recheck: %+v", fresh)
	}
	refreshed := c.state("refresh", next.action())
	if refreshed.Probe.ID != "" || c.probe().Done != 0 {
		t.Fatal("stale results after refresh")
	}
	rerun := c.state("probe", refreshed.action())
	c.waitProbe(func(p clientProbe) bool { return !p.Running })
	replaced := c.state("import", rerun.source(testFeed))
	if replaced.Probe.ID != "" || len(c.probe().Results) > 0 {
		t.Fatal("stale results after replacement")
	}
}

func TestPanelProbeShutdown(t *testing.T) {
	c := makePanel(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cert, err := certificate(c.app.config.StateDir, testLAN().Address)
	if err != nil {
		t.Fatal(err)
	}
	stopping, release := make(chan struct{}), make(chan struct{})
	c.app.measure = func(ctx context.Context, _ []Location, _ func(ProbeResult)) error {
		<-ctx.Done()
		close(stopping)
		<-release
		return ctx.Err()
	}
	imported := c.state("import", c.login().source(testFeed))
	c.state("probe", imported.action())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.app.serve(ctx, listener, cert) }()
	cancel()
	select {
	case <-stopping:
	case <-done:
		t.Fatal("server exited before cancelling probe")
	case <-time.After(2 * time.Second):
		t.Fatal("server did not cancel probe")
	}
	select {
	case <-done:
		t.Fatal("server exited before Xray")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server blocked after Xray exited")
	}
}

const previewVersion = "1.6.1-1"

// The preview has no release client, package manager or persistent changes.
type previewUpdates struct {
	app            *panel
	id, revision   string
	expires, ready time.Time
}

func (u *previewUpdates) Check(_ context.Context, revision string) error {
	u.id, u.revision, u.expires = randomToken(), revision, time.Now().Add(10*time.Minute)
	return nil
}

func (u *previewUpdates) Busy() bool { return time.Now().Before(u.ready) }

func (u *previewUpdates) State(revision string) updateState {
	s := updateState{Installed: packageVersion}
	if u.Busy() {
		s.Installing, s.Target = true, previewVersion
		return s
	}
	if !u.ready.IsZero() {
		s.Installed, s.Target, s.Result = previewVersion, previewVersion, "updated"
	}
	if revision != "" && revision == u.revision && time.Now().Before(u.expires) {
		s.Checked, s.Target, s.Result = true, "", ""
		if u.ready.IsZero() {
			s.Available, s.ID = previewVersion, u.id
		}
	}
	return s
}

func (u *previewUpdates) Start(id, revision string) error {
	if id == "" || id != u.State(revision).ID {
		return errUpdateOffer
	}
	u.expires, u.ready = time.Time{}, time.Now().Add(4*time.Second)
	// The actual service loses all sessions when its process restarts.
	u.app.auth.Lock()
	clear(u.app.sessions)
	u.app.auth.Unlock()
	return nil
}

// Keep the preview completely offline, including subscription refreshes.
func previewProbes(t *testing.T, app *panel) {
	app.updates = &previewUpdates{app: app}
	g := app.config.Guard.(*simulatedGuard)
	g.profile.Address, g.profile.Prefix, g.profile.Bridge = "10.13.6.9", 23, "br3"
	g.profile.URL = "https://" + g.profile.host()
	app.home = g.profile
	switch os.Getenv("BLANC_PREVIEW_GUARD") {
	case "on":
		g.status = GuardStatus{Enabled: true, Active: true}
	case "error":
		g.status = GuardStatus{Enabled: true, Error: errGuardRules.Error()}
	case "warning":
		g.status = GuardStatus{Active: true, Error: errGuardOrphan.Error()}
	}

	const demo = "https://demo.test/preview"
	const feed = "vless://one@a.test:443?security=tls#🇩🇪 Берлин\n" +
		"vless://two@b.test:443?security=tls#🇵🇱 Варшава\n" +
		"vless://three@c.test:443?security=tls#🇫🇮 Хельсинки\n" +
		"vless://four@d.test:443?security=tls#🇳🇱 Амстердам\n" +
		"vless://five@e.test:443?security=tls#🇫🇷 Париж\n" +
		"vless://six@f.test:443?security=tls#🇯🇵 Токио\n" +
		"vless://seven@g.test:443?security=tls#🇨🇭 Цюрих\n" +
		"ss://demo#🇨🇦 Монреаль"
	round := 0
	app.fetch = func(_ context.Context, source string) ([]Location, error) {
		if source == demo {
			round++
			source = strings.ReplaceAll(feed, "?security=tls", "?security=tls&sni=round"+strconv.Itoa(round)+".example.org")
		}
		return parseFeed([]byte(source))
	}
	if os.Getenv("BLANC_PREVIEW_FEED") == "1" {
		if err := app.importLocations(context.Background(), demo); err != nil {
			t.Fatal(err)
		}
	}
	app.measure = func(ctx context.Context, locations []Location, emit func(ProbeResult)) error {
		values := []int64{121, 0, 36, 82, -1, 314, 58, 74}
		for i, l := range locations {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(750 * time.Millisecond):
			}
			r := ProbeResult{ID: l.ID}
			ms := values[i%len(values)]
			switch {
			case l.Reason != "":
				r.Status = "unsupported"
			case ms < 0:
				r.Status = "error"
			case ms == 0:
				r.Status = "failed"
			default:
				r.Status, r.MS, r.HTTPCode = "ok", ms, 200
				r.ExitIP, r.Country = "203.0.113.42", "DE"
				if i%3 == 2 {
					r.ExitIP, r.Country = "2001:db8:abc:abcd:1234:4242:42:1", "US"
				}
				if i%4 == 0 {
					r.ExitIP, r.Country = "", ""
					r.HTTPCode = 403
					r.Challenge = true
				}
			}
			emit(r)
		}
		return nil
	}
}

func TestPanelExitMetadata(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	c.app.measure = func(_ context.Context, locs []Location, emit func(ProbeResult)) error {
		emit(ProbeResult{ID: locs[0].ID, Status: "ok", MS: 204, HTTPCode: 200, ExitIP: "1.1.1.1", Country: "AU"})
		return nil
	}
	c.state("probe", s.action())
	p := c.waitProbe(func(v clientProbe) bool { return !v.Running })
	for _, v := range []clientProbe{p, c.state("state", nil).Probe} {
		if len(v.Results) != 1 || v.Results[0].ExitIP != "1.1.1.1" || v.Results[0].Country != "AU" {
			t.Fatal("exit missing from authorized state")
		}
	}
	data, err := os.ReadFile(c.app.stateFile())
	if err != nil || strings.Contains(string(data), "1.1.1.1") {
		t.Fatal("unexpected disk state")
	}
}

func (s clientState) guard(enabled bool) map[string]any {
	return map[string]any{"revision": s.Revision, "enabled": enabled, "confirm": true}
}

func TestPanelGuardRequiresAuthorizedConfirmedAction(t *testing.T) {
	c := makePanel(t)
	const path = "/api/guard"
	c.send(c.request(path, struct{}{}), 401)
	s := c.login()
	c.send(c.request(path, nil), 405)
	r := c.request(path, s.guard(true))
	r.Header.Del("Origin")
	c.send(r, 403)
	r = c.request(path, s.guard(true))
	r.Header.Set("Origin", "https://other.test")
	c.send(r, 403)
	r = c.request(path, s.guard(true))
	r.Header.Set("Content-Type", "text/plain")
	c.send(r, 415)
	c.send(c.request(path, s.guard(true)), 200)
	on := c.state("state", nil)
	if on.Guard == nil || !on.Guard.Enabled || !on.Guard.Active || on.Guard.Error != "" || on.Revision == s.Revision {
		t.Fatalf("activation not reflected in dashboard: %+v", on)
	}
	c.send(c.request(path, s.guard(false)), 409)
	for _, body := range []map[string]any{
		{"revision": on.Revision, "enabled": false},
		{"revision": on.Revision, "enabled": false, "confirm": false},
		{"revision": on.Revision, "confirm": true},
		{"revision": on.Revision, "enabled": nil, "confirm": true},
		{"revision": on.Revision, "enabled": "false", "confirm": true},
	} {
		c.send(c.request(path, body), 400)
	}
	if now := c.state("state", nil); now.Revision != on.Revision || !now.Guard.Active {
		t.Fatal("an unconfirmed operation disabled protection")
	}
	off := c.state("guard", on.guard(false))
	if off.Guard == nil || off.Guard.Enabled || off.Guard.Active || off.Guard.Error != "" || off.Revision == on.Revision {
		t.Fatalf("disable not confirmed: %+v", off)
	}
	checkConfigFile(t, filepath.Join(c.app.config.Dir, outboundFile), configOriginal)
}

func TestPanelGuardDoesNotResetLocationOrMeasurements(t *testing.T) {
	c := makePanel(t)
	s := c.state("import", c.login().source(testFeed))
	c.app.measure = func(_ context.Context, locs []Location, emit func(ProbeResult)) error {
		emit(ProbeResult{ID: locs[0].ID, Status: "ok", MS: 142, ExitIP: "203.0.113.2", Country: "DE"})
		return nil
	}
	s = c.state("probe", s.action())
	p := c.waitProbe(func(v clientProbe) bool { return !v.Running })
	chosen := c.state("apply", s.choose(0))
	c.app.config.Restart = func() error { t.Fatal("guard change restarted XKeen"); return nil }
	on := c.state("guard", chosen.guard(true))
	c.send(c.request("/api/apply", chosen.choose(1)), 409)
	c.send(c.request("/api/restore", chosen.action()), 409)
	again := c.state("guard", on.guard(true))
	c.send(c.request("/api/guard", on.guard(false)), 409)
	if again.Current != chosen.Current || !again.Backup || again.Probe.ID != p.ID || len(again.Probe.Results) != 1 || again.Probe.Results[0].ExitIP != "203.0.113.2" {
		t.Fatal("protection change lost location, backup or measurements")
	}
}

func TestPanelGuardSessionRotation(t *testing.T) {
	c := makePanel(t)
	before := c.login()
	on := c.state("guard", before.guard(true))
	m := c.app.config
	if err := os.Remove(filepath.Join(m.StateDir, "password")); err != nil {
		t.Fatal(err)
	}
	app, err := newPanel(m, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	old := c.app.password
	c.app = app
	c.send(c.request("/api/guard", on.guard(false)), 401)
	c.send(c.request("/api/login", map[string]string{"password": old}), 401)
	assertSetupState(t, c, true)
	c.send(c.request(setupPath, ownerRequest(setupPath, app.setupCode, ownerPassphrase)), 204)
	after := c.state("login", map[string]string{"password": ownerPassphrase})
	c.send(c.request("/api/guard", on.guard(false)), 409)
	if after.Guard == nil || !after.Guard.Active || after.Revision == on.Revision {
		t.Fatal("panel restart lost protection or accepted a stale view")
	}
}

func TestPanelGuardLiveStatusAndRepair(t *testing.T) {
	c := makePanel(t)
	g := c.app.config.Guard.(*simulatedGuard)
	c.send(c.request("/api/state", nil), 401)
	if g.reads != 0 {
		t.Fatal("unauthorized request inspected the firewall")
	}
	s := c.login()
	if s.Guard == nil || *s.Guard != (GuardStatus{}) {
		t.Fatal("login did not report disabled protection")
	}
	reads := g.reads
	for range 3 {
		c.probe()
	}
	if g.reads != reads {
		t.Fatal("polling progress inspected the firewall")
	}
	g.status = GuardStatus{Enabled: true, Active: true, Error: errGuardRules.Error()}
	c.send(c.request("/api/guard", s.guard(false)), 409)
	warning := c.state("state", nil)
	if warning.Guard == nil || !warning.Guard.Active || warning.Guard.Error == "" || warning.Revision == s.Revision {
		t.Fatal("stale view hid an active but inconsistent guard")
	}
	repaired := c.state("guard", warning.guard(true))
	if !repaired.Guard.Active || repaired.Guard.Error != "" {
		t.Fatal("explicit repair failed")
	}
	g.status.Active = false
	g.status.Error = errGuardRCI.Error()
	c.send(c.request("/api/guard", repaired.guard(false)), 409)
	failed := c.state("state", nil)
	if failed.Guard.Active || !failed.Guard.Enabled || failed.Guard.Error == "" {
		t.Fatal("lost failed protection state")
	}
	off := c.state("guard", failed.guard(false))
	if *off.Guard != (GuardStatus{}) {
		t.Fatal("explicit disable left protection behind")
	}
}

func TestPanelGuardFailedChangeNeverReportsSuccess(t *testing.T) {
	for _, result := range []error{errors.New("private-user"), nil} {
		c := makePanel(t)
		g := c.app.config.Guard.(*simulatedGuard)
		g.set = func(bool) error {
			g.status = GuardStatus{Enabled: true, Error: errGuardRules.Error()}
			return result
		}
		s := c.login()
		c.send(c.request("/api/guard", s.guard(true)), 422)
		now := c.state("state", nil)
		if now.Guard.Active || !now.Guard.Enabled || now.Guard.Error == "" || now.Revision == s.Revision {
			t.Fatal("partial installation was not visible")
		}
	}
}

func TestPanelGuardBlocksUnsafeApplyAndRestore(t *testing.T) {
	c := makePanel(t)
	m := c.app.config
	g := m.Guard.(*simulatedGuard)
	s := c.state("import", c.login().source(testFeed))
	s = c.state("apply", s.choose(0))
	m.Test = func(string) error { t.Fatal("unsafe change reached Xray validation"); return nil }
	m.Restart = func() error { t.Fatal("unsafe change restarted XKeen"); return nil }
	for _, st := range []GuardStatus{
		{Error: errGuardRules.Error()},
		{Active: true, Error: errGuardOrphan.Error()},
		{Enabled: true, Error: errGuardRCI.Error()},
		{Enabled: true, Active: true, Error: errGuardRules.Error()},
		{Enabled: true},
		{Enabled: true, Active: true},
	} {
		g.status = st
		g.ensure = nil
		if st.Active && st.Enabled && st.Error == "" {
			g.ensure = func() error { return errors.New("private-sni") }
		}
		view := c.state("state", nil)
		c.send(c.request("/api/apply", view.choose(1)), 422)
		c.send(c.request("/api/restore", view.action()), 422)
		if now := c.state("state", nil); now.Current != s.Current || !now.Backup {
			t.Fatal("failed protection lost selection or backup")
		}
	}
}

func TestPanelGuardLossDuringValidationDoesNotRestart(t *testing.T) {
	for _, missing := range []bool{false, true} {
		c := makePanel(t)
		m := c.app.config
		g := m.Guard.(*simulatedGuard)
		s := c.state("import", c.login().source(testFeed))
		s = c.state("guard", s.guard(true))
		m.Test = func(string) error {
			if missing {
				// No marker means Ensure alone succeeds as a no-op.
				g.status = GuardStatus{}
			} else {
				g.ensure = func() error { return errGuardRCI }
			}
			return nil
		}
		m.Restart = func() error { t.Fatal("restarted after loss of protection"); return nil }
		c.send(c.request("/api/apply", s.choose(1)), 422)
		checkConfigFile(t, filepath.Join(m.Dir, outboundFile), configOriginal)
		if m.HasBackup() {
			t.Fatal("failed pre-restart check created an undo entry")
		}
	}
}

func TestPanelGuardFailureAfterRestartPreservesAppliedConfig(t *testing.T) {
	c := makePanel(t)
	m := c.app.config
	g := m.Guard.(*simulatedGuard)
	s := c.state("import", c.login().source(testFeed))
	s = c.state("guard", s.guard(true))
	restarts := 0
	m.Restart = func() error {
		restarts++
		g.ensure = func() error { return errGuardRCI }
		g.status = GuardStatus{Enabled: true, Error: errGuardRCI.Error()}
		return nil
	}
	w := c.send(c.request("/api/apply", s.choose(0)), 422)
	now := c.state("state", nil)
	if restarts != 1 || !strings.Contains(w.Body.String(), "Kill Switch") || !now.Backup || now.Current != s.Locations[0].ID || now.Guard.Active {
		t.Fatal("successful restart triggered rollback or hid protection failure")
	}
}

func TestPanelGuardBlocksUnprotectedRollback(t *testing.T) {
	c := makePanel(t)
	m := c.app.config
	g := m.Guard.(*simulatedGuard)
	s := c.state("import", c.login().source(testFeed))
	s = c.state("guard", s.guard(true))
	restarts := 0
	m.Restart = func() error {
		restarts++
		g.ensure = func() error { return errGuardRules }
		return errors.New("private-server")
	}
	w := c.send(c.request("/api/apply", s.choose(0)), 422)
	checkConfigFile(t, filepath.Join(m.Dir, outboundFile), configOriginal)
	if restarts != 1 || !strings.Contains(w.Body.String(), "Kill Switch") {
		t.Fatal("unsafe rollback restart attempted or not explained")
	}
}

func TestPanelPreviewGuard(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want GuardStatus
	}{
		{"on", GuardStatus{Enabled: true, Active: true}},
		{"error", GuardStatus{Enabled: true, Error: errGuardRules.Error()}},
		{"warning", GuardStatus{Active: true, Error: errGuardOrphan.Error()}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("BLANC_PREVIEW_GUARD", tc.mode)
			t.Setenv("BLANC_PREVIEW_FEED", "1")
			c := makePanel(t)
			previewProbes(t, c.app)
			s := c.login()
			if p := s.Profile; p.Address != "10.13.6.9" || p.Prefix != 23 || p.Bridge != "br3" || p.Policy != "Policy7" ||
				p.PolicyName != "Xkeen" || p.Mark != "1a2b" || p.Table4 != 4103 || p.Table6 != 7103 || p.WAN != "PPPoE2" ||
				p.URL != "https://10.13.6.9:9443" || s.HomeError != "" {
				t.Fatal("wrong demo binding", p)
			}
			if *s.Guard != tc.want || len(s.Locations) == 0 {
				t.Fatal("preview did not simulate protection and the feed")
			}
			s = c.state("guard", s.guard(true))
			if !s.Guard.Active || s.Guard.Error != "" {
				t.Fatal("preview repair failed")
			}
			s = c.state("guard", s.guard(false))
			if s.Guard.Active || s.Guard.Enabled || s.Guard.Error != "" {
				t.Fatal("preview disable failed")
			}
		})
	}
}

func TestPanelGuardShowsPolicyFailureWithoutLeakingSystemErrors(t *testing.T) {
	c := makePanel(t)
	g := c.app.config.Guard.(*simulatedGuard)
	g.set = func(bool) error { return errGuardPolicy }
	s := c.login()
	w := c.send(c.request("/api/guard", s.guard(true)), 422)
	if !strings.Contains(w.Body.String(), errGuardPolicy.Error()) {
		t.Fatal("failure before activation hid the missing policy")
	}
	c.send(c.request("/api/guard", s.guard(true)), 409)
	g.set = func(bool) error { return errors.New("private-user") }
	c.send(c.request("/api/guard", c.state("state", nil).guard(true)), 422)
}

func TestPanelGuardConflictsWithRefreshAndLocationChanges(t *testing.T) {
	c := makePanel(t)
	c.app.fetch = func(context.Context, string) ([]Location, error) { return parseFeed([]byte(testFeed)) }
	s := c.state("import", c.login().source("https://example.test/secret-link"))
	g := c.app.config.Guard.(*simulatedGuard)
	g.set = func(enabled bool) error {
		c.send(c.request("/api/apply", s.choose(0)), 423)
		c.send(c.request("/api/refresh", s.action()), 423)
		c.send(c.request("/api/probe", s.action()), 423)
		g.status = GuardStatus{Enabled: enabled, Active: enabled}
		return nil
	}
	s = c.state("guard", s.guard(true))
	c.app.fetch = func(context.Context, string) ([]Location, error) {
		c.send(c.request("/api/guard", s.guard(false)), 423)
		return parseFeed([]byte(testFeed))
	}
	fresh := c.state("refresh", s.action())
	if !fresh.Guard.Active || fresh.Current != "" {
		t.Fatal("conflicting operation changed the dashboard")
	}
}
