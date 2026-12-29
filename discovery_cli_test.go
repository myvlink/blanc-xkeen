package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDetectCommandReadOnly(t *testing.T) {
	for _, scenario := range []string{"complete", "no policy", "no provider", "no Home"} {
		t.Run(scenario, func(t *testing.T) {
			f := testRouter(t)
			state := filepath.Join(t.TempDir(), "missing")
			g := &Guard{dir: state, run: f.run, transport: f}
			d := g.discovery()
			d.xkeen, d.sysNet = f.d.xkeen, f.d.sysNet
			switch scenario {
			case "no policy":
				f.policyCode = 0
			case "no provider":
				f.fail = "ndmc"
			case "no Home":
				f.interfaceCode = 0
			}
			var out, stderr bytes.Buffer
			code := d.detectCommand([]string{"detect"}, &out, &stderr)
			if _, err := os.Lstat(state); !os.IsNotExist(err) {
				t.Fatal("detect created state")
			}
			if strings.Contains(out.String()+stderr.String(), "secret-") || stderr.Len() != 0 {
				t.Fatal(out.String(), stderr.String())
			}
			var result map[string]any
			decoder := json.NewDecoder(&out)
			if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF || result["arch"] == nil {
				t.Fatal("expected one JSON object", result, err)
			}
			if scenario == "no Home" {
				if code != 1 || result["error"] == nil || result["url"] != nil || len(f.reads) != 1 {
					t.Fatal("unsafe failure", code, result, f.reads)
				}
				return
			}
			if code != 0 || result["address"] != "10.13.6.9" || result["prefix"] != float64(23) || result["url"] != "https://10.13.6.9:9443" || result["bridge"] != "br5" {
				t.Fatal("wrong LAN", code, result)
			}
			if scenario == "no policy" && (result["policyError"] == nil || result["policy"] != nil) {
				t.Fatal(result)
			}
			if scenario == "no provider" && (result["wanError"] == nil || result["wan"] != nil || result["policy"] != "Policy7") {
				t.Fatal(result)
			}
			if scenario == "complete" && (result["policyName"] != "Xkeen" || result["mark"] != "1a2b" || result["table4"] != float64(4103) || result["table6"] != float64(7103) || result["wan"] != "GigabitEthernet0/Vlan2") {
				t.Fatal(result)
			}
		})
	}
}

func TestDetectCommandRejectsArgumentsBeforeAnyDeviceAccess(t *testing.T) {
	for _, args := range [][]string{{"detect", "guard", "on"}, {"detect", "--help"}, {"unknown"}} {
		f := testRouter(t)
		var out, stderr bytes.Buffer
		if code := f.d.detectCommand(args, &out, &stderr); code != 2 || len(f.reads) > 0 || out.Len() != 0 || !strings.Contains(stderr.String(), "detect") {
			t.Fatal("unexpected CLI behavior", code, f.reads, out.String(), stderr.String())
		}
	}
}

func TestPanelDetectedNetwork(t *testing.T) {
	m, _ := configFixture(t)
	p := testRouter(t).detect()
	app, err := newPanel(m, p)
	if err != nil {
		t.Fatal(err)
	}
	if panelServer(app).Addr != "10.13.6.9:9443" || app.lan.String() != "10.13.6.0/23" {
		t.Fatal(app.host, app.lan)
	}
	for _, tc := range []struct {
		peer, host, origin string
		status             int
	}{
		{"10.13.7.10:6000", "10.13.6.9:9443", "https://10.13.6.9:9443", 200},
		{"10.13.8.10:6000", "10.13.6.9:9443", "https://10.13.6.9:9443", 403},
		{"10.13.7.10:6000", "192.168.1.1:9443", "https://10.13.6.9:9443", 403},
		{"10.13.7.10:6000", "10.13.6.9:9443", panelOrigin, 403},
	} {
		req := httptest.NewRequest("GET", "https://"+tc.host+"/", nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
	m.StateDir = filepath.Join(t.TempDir(), "missing")
	if _, err := newPanel(m, routerProfile{}); err == nil {
		t.Fatal("empty network accepted")
	}
	if _, err := os.Stat(m.StateDir); !os.IsNotExist(err) {
		t.Fatal("initialized state before validating LAN")
	}
}

func TestPanelTLSAddressChangeKeepsKeyAndAccess(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	password := randomToken()
	writeConfigFile(t, filepath.Join(dir, "password"), password+"\n")
	first, err := certificate(dir, "10.13.6.9")
	if err != nil {
		t.Fatal(err)
	}
	same, err := certificate(dir, "10.13.6.9")
	if err != nil || !bytes.Equal(first.Leaf.Raw, same.Leaf.Raw) {
		t.Fatal("changed certificate on same IP", err)
	}
	next, err := certificate(dir, "172.16.4.1")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Leaf.Raw, next.Leaf.Raw) || !bytes.Equal(first.Leaf.RawSubjectPublicKeyInfo, next.Leaf.RawSubjectPublicKeyInfo) ||
		next.Leaf.VerifyHostname("10.13.6.9") == nil || next.Leaf.VerifyHostname("172.16.4.1") != nil || next.Leaf.NotAfter.Sub(next.Leaf.NotBefore) != 800*24*time.Hour {
		t.Fatal("unexpected certificate migration")
	}
	if got, err := loadPanelAccess(dir, true); err != nil || got.password != password {
		t.Fatal("password changed", err)
	}
}

func startContendedEarlyGuard(t *testing.T, d *guardDevice) {
	t.Helper()
	// A concurrent S04 holds the same directory lock while its
	// xtables read times out. Give it an independent command log.
	early := testGuardDevice(t)
	early.g.dir = d.g.dir
	reading, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	early.g.run = func(in, name string, args ...string) (string, error) {
		switch name {
		case "/opt/sbin/iptables":
			close(reading)
			<-release
			return "", syscall.ETIMEDOUT
		case "/opt/sbin/ip6tables":
			return "", syscall.ETIMEDOUT
		}
		return early.run(in, name, args...)
	}
	go func() { done <- early.g.Ensure() }()
	select {
	case err := <-done:
		t.Fatal("expected S04 to start reading xtables", err)
	case <-reading:
	}
	time.AfterFunc(40*time.Millisecond, func() { close(release) })
	t.Cleanup(func() {
		if err := <-done; err != errGuardRules {
			t.Error("unexpected early result", err)
		}
		early.noWrites()
	})
	d.before = func(cmd string) {
		if strings.Contains(cmd, "tables -w") {
			select {
			case <-release:
			default:
				t.Fatal("raced early xtables check")
			}
		}
	}
}

func TestDaemonRestoresGuardWhenHomeArrives(t *testing.T) {
	for _, scenario := range []string{"first install", "healthy", "late", "late boot", "busy", "conflict", "damaged"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			if scenario != "first install" {
				d.cli("on", 0)
			}
			if scenario == "late boot" {
				d.cli("boot-on", 0)
			}
			wantFilter, wantDirect := d.filter, d.mangle
			d.writes = nil
			if scenario != "healthy" && scenario != "first install" {
				d.filter = [2]string{guardBase, guardBase}
				addresses := d.addresses
				d.addresses, d.interfaceCode, d.policyCode = "", 503, 503
				for range 4 {
					d.cli("ensure", 1)
				}
				d.noWrites()
				d.addresses, d.interfaceCode, d.policyCode = addresses, 200, 200
			}
			switch scenario {
			case "late boot":
				d.mangle[0] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
			case "busy":
				startContendedEarlyGuard(t, d)
			case "conflict":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy8", 1)
			case "damaged":
				writeConfigFile(t, d.g.path(), "invalid\n")
			}
			d.reads = nil
			listen := func(network, addr string) (net.Listener, error) {
				if addr != "10.13.6.9:9443" || len(d.writes) != 0 {
					t.Fatal("repaired before binding Home", d.writes)
				}
				// Stop on the first Accept, after startup and TLS preparation.
				l, err := net.Listen(network, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				return l, l.Close()
			}
			if err := run(t.Context(), d.g, listen); !errors.Is(err, net.ErrClosed) {
				t.Fatal("did not reach the dashboard listener", err)
			}
			if scenario == "conflict" && strings.Count(strings.Join(d.reads, ","), "policy") != 1 {
				t.Fatal("expected one recovery attempt on mismatch", d.reads)
			}
			switch scenario {
			case "late", "late boot", "busy":
				if d.filter != wantFilter || d.mangle != wantDirect {
					t.Fatal("failed to restore previous protection", d.writes)
				}
				for _, cmd := range d.writes {
					if strings.HasPrefix(cmd, "/bin/ndmc ") {
						t.Fatal("automatic native write", cmd)
					}
				}
			default:
				d.noWrites()
				if scenario == "first install" {
					if strings.Join(d.reads, ",") != "interface,ip" {
						t.Fatal("probed guard settings without intent", d.reads)
					}
					if _, err := os.Stat(d.g.path()); !os.IsNotExist(err) {
						t.Fatal("activated protection on first install")
					}
				}
			}
		})
	}
}

func TestListenHomeRetriesDiscoveryBeforeBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	f := testRouter(t)
	calls := 0
	listen := func(network, addr string) (net.Listener, error) {
		calls++
		if network != "tcp4" {
			t.Fatal(network)
		}
		switch calls {
		case 1:
			if addr != "10.13.6.9:9443" {
				t.Fatal(addr)
			}
			f.interfaces = strings.Replace(f.interfaces, "10.13.6.9", "10.13.6.15", 1)
			f.addresses = strings.Replace(f.addresses, "10.13.6.9", "10.13.6.15", 1)
			return nil, syscall.EADDRNOTAVAIL
		case 2:
			if addr != "10.13.6.15:9443" {
				t.Fatal("stale bind", addr)
			}
			return nil, syscall.EADDRINUSE
		default:
			t.Fatal("retry after fatal bind failure")
		}
		return nil, nil
	}
	_, _, err := f.d.listenHome(ctx, listen, time.Millisecond)
	if !errors.Is(err, syscall.EADDRINUSE) || calls != 2 || strings.Join(f.reads, ",") != "interface,ip,interface,ip" {
		t.Fatal(calls, err, f.reads)
	}
}

type cancelOnRetry struct {
	*routerFixture
	cancel context.CancelFunc
}

func (c cancelOnRetry) RoundTrip(r *http.Request) (*http.Response, error) {
	if len(c.reads) > 0 {
		c.cancel()
	}
	return c.routerFixture.RoundTrip(r)
}

func TestListenHomeNeverBindsWhenAmbiguous(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"two Home aliases", "Guest", "Home"},
		{"guest subnet inside Home", "192.168.80.1", "10.13.7.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			f.interfaces = strings.Replace(f.interfaces, tc.old, tc.next, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			f.d.transport = cancelOnRetry{f, cancel}
			defer cancel()
			_, _, err := f.d.listenHome(ctx, func(network, addr string) (net.Listener, error) {
				t.Fatalf("unsafe bind %s %s", network, addr)
				return nil, nil
			}, time.Millisecond)
			if !errors.Is(err, context.Canceled) || len(f.reads) != 2 {
				t.Fatal("no retry or cancellation", err, f.reads)
			}
		})
	}
}

func TestDetectDoesNotTouchExistingAccessOrProtection(t *testing.T) {
	f := testRouter(t)
	g := &Guard{dir: t.TempDir(), run: f.run, transport: f}
	names := []string{"password", "setup-code", "guard.enabled", "boot.enabled", "cert.pem", "key.pem", "subscription.json"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(g.dir, name), []byte("secret-state"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	d := g.discovery()
	d.xkeen, d.sysNet = f.d.xkeen, f.d.sysNet
	var out bytes.Buffer
	if code := d.detectCommand([]string{"detect"}, &out, &out); code != 0 || strings.Contains(out.String(), "secret-state") {
		t.Fatal(code, out.String())
	}
	if files, err := os.ReadDir(g.dir); err != nil || len(files) != len(names) {
		t.Fatal(files, err)
	}
	for _, name := range names {
		if data, err := os.ReadFile(filepath.Join(g.dir, name)); err != nil || string(data) != "secret-state" {
			t.Fatal(name, err)
		}
	}
}
