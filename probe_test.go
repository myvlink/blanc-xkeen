package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func probeFeed(t *testing.T, links ...string) []Location {
	t.Helper()
	nodes, err := parseFeed([]byte(strings.Join(links, "\n")))
	if err != nil || len(nodes) != len(links) {
		t.Fatalf("incorrect probe fixture: %v", err)
	}
	return nodes
}

func TestProbeIsolatedConfig(t *testing.T) {
	nodes := probeFeed(t, testFeedNode, testFeedURL+"security=tls&type=ws&path=%2Fws&host=edge.example.org&alpn=h2%2Chttp%2F1.1",
		testFeedURL+testFeedReality+"&type=grpc&serviceName=Channel&mode=multi&authority=edge.example.org",
		testFeedURL+testFeedReality+"&type=xhttp&path=%2Fpush&mode=stream-up&host=edge.example.org")
	r := probeRunner{lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if host != "node.example.org" || network != "ip" {
			t.Fatal("unexpected lookup")
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("1.1.1.1")}, nil
	}}
	var targets []probeTarget
	original := make([][]byte, len(nodes))
	for i, node := range nodes {
		original[i] = bytes.Clone(node.Outbound)
		target, status := r.prepare(t.Context(), node)
		if status != "" {
			t.Fatalf("profile %d rejected: %s", i, status)
		}
		targets = append(targets, target)
	}
	const dir = "/tmp/.probe-test"
	raw := buildProbeConfig(dir, targets)
	var config struct {
		Inbounds []struct {
			Tag, Protocol, Listen string
			Port                  any
			Settings              map[string]any
		}
		Outbounds []json.RawMessage
		Routing   struct {
			Rules []struct {
				InboundTag  []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Inbounds) != len(nodes) || len(config.Outbounds) != len(nodes)+1 || len(config.Routing.Rules) != len(nodes) ||
		configFields(config.Outbounds[0])["protocol"].text() != "blackhole" {
		t.Fatal("must isolate each route and block unmatched traffic")
	}
	seen := make(map[string]bool)
	for i, in := range config.Inbounds {
		rule := config.Routing.Rules[i]
		outbound := config.Outbounds[i+1]
		for _, v := range []string{in.Listen, in.Tag, rule.OutboundTag} {
			if v == "" || seen[v] {
				t.Fatalf("reused socket or tag: %q", v)
			}
			seen[v] = true
		}
		if in.Port != nil || filepath.Dir(in.Listen) != dir || in.Protocol != "dokodemo-door" ||
			!reflect.DeepEqual(in.Settings, map[string]any{"address": "cp.cloudflare.com", "port": float64(443), "network": "tcp"}) ||
			!slices.Equal(rule.InboundTag, []string{in.Tag}) || rule.OutboundTag != configFields(outbound)["tag"].text() {
			t.Fatalf("unexpected route for profile %d", i)
		}
		want := strings.Replace(string(original[i]), "node.example.org", "1.1.1.1", 1)
		want = strings.Replace(want, `"serverName":""`, `"serverName":"node.example.org"`, 1)
		want = strings.Replace(want, "vless-reality", rule.OutboundTag, 1)
		var expected, actual any
		if json.Unmarshal([]byte(want), &expected) != nil || json.Unmarshal(outbound, &actual) != nil ||
			!reflect.DeepEqual(expected, actual) || !bytes.Equal(original[i], nodes[i].Outbound) {
			t.Errorf("profile %d lost connection parameters or mutated subscription", i)
		}
	}
}

func TestProbeRejectsUnsafeAddressesAndBadData(t *testing.T) {
	nodes := probeFeed(t, "trojan://secret@node.example.org:443",
		"vless://user@127.0.0.1:443?security=tls", "vless://user@[::ffff:192.168.1.1]:443?security=tls",
		testFeedNode, testFeedURL+"security=tls", testFeedNode, testFeedNode)
	nodes[4].Outbound = json.RawMessage(`{"protocol":"freedom"}`)
	nodes[5].Outbound = json.RawMessage("bad-private-data")
	nodes[6].Outbound = bytes.ReplaceAll(nodes[6].Outbound, []byte("node.example.org"), []byte("unreachable.example.org"))
	r := probeRunner{lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "unreachable.example.org" {
			return nil, errors.New("secret")
		}
		return []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("::1")}, nil
	}}
	got := map[string]string{}
	err := r.run(t.Context(), nodes, func(result ProbeResult) {
		if got[result.ID] != "" || result.MS != 0 {
			t.Errorf("unexpected result: %+v", result)
		}
		got[result.ID] = result.Status
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"unsupported", "unsupported", "unsupported", "unsupported", "error", "error", "failed"} {
		if got[nodes[i].ID] != want {
			t.Errorf("profile %d: want %s, got %q", i, want, got[nodes[i].ID])
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runProbes(ctx, nodes, func(ProbeResult) { t.Error("result after cancellation") }); !errors.Is(err, context.Canceled) {
		t.Errorf("cancellation: %v", err)
	}
}

func TestProbePreservesExplicitSNIAndIgnoresForeignDialOptions(t *testing.T) {
	node := probeFeed(t, "vless://user@1.1.1.1:443?security=tls&sni=edge.example.org")[0]
	node.Outbound = bytes.Replace(node.Outbound, []byte(`"streamSettings":{`),
		[]byte(`"streamSettings":{"sockopt":{"dialerProxy":"secret"},"xhttpSettings":{"downloadSettings":{"address":"127.0.0.1"}},`), 1)
	r := probeRunner{}
	target, status := r.prepare(t.Context(), node)
	if status != "" {
		return
	} // Rejecting unrecognised options is also safe.
	raw := string(buildProbeConfig("/tmp/test", []probeTarget{target}))
	if strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, "secret") || !strings.Contains(raw, "edge.example.org") {
		t.Fatal("unsafe settings reached Xray or SNI lost")
	}
}

func TestProbeHTTPS(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "probe-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "test.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"cp.cloudflare.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	var requests atomic.Int32
	srv := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		ErrorLog:  log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.ServerName != "cp.cloudflare.com" || r.Host != "cp.cloudflare.com" ||
				r.Method != "GET" || r.RequestURI != "/cdn-cgi/trace" {
				t.Error("wrong HTTPS destination")
			}
			switch requests.Add(1) {
			case 1:
				time.Sleep(25 * time.Millisecond)
				w.WriteHeader(204)
			case 2:
				http.Redirect(w, r, "/cdn-cgi/trace", 302)
			case 3:
				fmt.Fprint(w, "fl=ignored\nip=1.1.1.1\nloc=AU\ncolo=SYD\n")
			case 4:
				w.Header().Set("Cf-Mitigated", "challenge")
				w.WriteHeader(403)
				fmt.Fprint(w, "ip=1.1.1.1\nloc=AU\n")
			case 5:
				w.WriteHeader(503)
			case 6:
				<-r.Context().Done()
			}
		}),
	}
	go srv.ServeTLS(l, "", "")
	defer srv.Close()
	if got := probeHTTPS(t.Context(), socket, x509.NewCertPool()); got.Status != "failed" || requests.Load() != 0 {
		t.Fatal("untrusted certificate accepted")
	}
	for i, code := range []int{204, 302, 200, 403, 503, 0} {
		want := "ok"
		timeout := time.Second
		if code == 0 {
			want = "failed"
			timeout = 150 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		got := probeHTTPS(ctx, socket, roots)
		cancel()
		if code == 200 {
			if got.ExitIP != "1.1.1.1" || got.Country != "AU" {
				t.Fatalf("exit data lost: %+v", got)
			}
		} else if got.ExitIP != "" || got.Country != "" {
			t.Fatal("used non-200 body")
		}
		if got.Status != want || got.HTTPCode != code || got.Challenge != (code == 403) || (i == 0 && got.MS < 25) || (code != 0 && got.MS < 1) || (code == 0 && got.MS != 0) || int(requests.Load()) != i+1 {
			t.Fatalf("request %d: %+v, total requests %d", i, got, requests.Load())
		}
	}
}

// The test binary doubles as a local Xray stand-in. It only accepts Unix
// connections and closes them without TLS, so every reached route must fail.
func TestProbeXrayHelper(t *testing.T) {
	if os.Getenv("PROBE_HELPER") != "1" {
		t.Skip("child process")
	}
	var config struct{ Inbounds []struct{ Listen string } }
	if json.NewDecoder(os.Stdin).Decode(&config) != nil || len(config.Inbounds) == 0 || len(config.Inbounds) > 64 {
		os.Exit(1)
	}
	for _, in := range config.Inbounds {
		info, err := os.Stat(filepath.Dir(in.Listen))
		if err != nil || info.Mode().Perm() != 0700 {
			os.Exit(1)
		}
		l, err := net.Listen("unix", in.Listen)
		if err != nil {
			os.Exit(1)
		}
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()
	}
	select {}
}

func fakeProbeRunner(t *testing.T, body string) probeRunner {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", "probe-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	r := probeRunner{binary: filepath.Join(tmp, "xray"), stateDir: tmp, tmpDir: tmp}
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
export PATH=/opt/bin:/bin:/usr/bin
test "$*" = 'run -format json -c stdin:'
test "${0##*/}" = blanc-probe
test ! -L "$0"
dir=${0%%/*}
test "$0" -ef "$dir/../xray"
test -z "${XRAY_LOCATION_CONFDIR:-}"
echo "$$" >> "$dir/../runs"
config=$(cat)
%s
export PROBE_HELPER=1
exec "%s" -test.run '^TestProbeXrayHelper$' <<END
$config
END
`, body, testBinary)
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_LOCATION_CONFDIR", "must-not-inherit")
	return r
}

func checkProbeCleanup(t *testing.T, r probeRunner, runs int) {
	t.Helper()
	entries, err := os.ReadDir(r.tmpDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("leftover probe artifacts: %v (%v)", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(r.tmpDir, "runs"))
	if err != nil || len(strings.Fields(string(data))) != runs {
		t.Fatalf("unexpected runs: %q (%v)", data, err)
	}
}

const probeLink = "vless://sample@1.1.1.1:443?security=tls"

func TestProbeBadProfileDoesNotBlockBatch(t *testing.T) {
	r := fakeProbeRunner(t, `case "$config" in *bad-profile*) echo "secret" >&2; exit 23;; esac`)
	nodes := probeFeed(t, probeLink, strings.Replace(probeLink, "sample", "bad-profile", 1), probeLink, probeLink)
	got := map[string]string{}
	err := r.run(t.Context(), nodes, func(result ProbeResult) {
		if got[result.ID] != "" {
			t.Error("duplicate result")
		}
		got[result.ID] = result.Status
	})
	if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "bad-profile") {
		t.Errorf("wrong error: %v", err)
	}
	for i, want := range []string{"failed", "error", "failed", "failed"} {
		if got[nodes[i].ID] != want {
			t.Errorf("profile %d: want %s, got %q", i, want, got[nodes[i].ID])
		}
	}
	checkProbeCleanup(t, r, 5)
}

func TestProbeBatchBoundAndSystemError(t *testing.T) {
	nodes := probeFeed(t, slices.Repeat([]string{probeLink}, 65)...)
	for _, tt := range []struct {
		body, want string
		runs       int
	}{
		{"", "failed", 2}, {"echo secret >&2; exit 1", "error", 1},
	} {
		r := fakeProbeRunner(t, tt.body)
		var got []ProbeResult
		err := r.run(t.Context(), nodes, func(result ProbeResult) { got = append(got, result) })
		if (err != nil) != (tt.want == "error") || len(got) != 65 || (err != nil && strings.Contains(err.Error(), "secret")) {
			t.Fatalf("got %d results and error %v", len(got), err)
		}
		for _, result := range got {
			if result.Status != tt.want {
				t.Fatal("incorrect status", result)
			}
		}
		checkProbeCleanup(t, r, tt.runs)
	}
}

func TestProbeCancellationCleansUp(t *testing.T) {
	r := fakeProbeRunner(t, "exec sleep 30")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nodes := probeFeed(t, probeLink)
	done := make(chan error, 1)
	go func() {
		done <- r.run(ctx, nodes, func(ProbeResult) { t.Error("unexpected result") })
	}()
	for {
		if data, err := os.ReadFile(filepath.Join(r.tmpDir, "runs")); err == nil && len(data) > 0 {
			cancel()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("process did not start: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	checkProbeCleanup(t, r, 1)
}

func TestProbeParallelism(t *testing.T) {
	var running, maximum, total atomic.Int32
	probeEach(t.Context(), 64, func(int) {
		count := running.Add(1)
		for old := maximum.Load(); old < count && !maximum.CompareAndSwap(old, count); old = maximum.Load() {
		}
		time.Sleep(time.Millisecond)
		total.Add(1)
		running.Add(-1)
	})
	if total.Load() != 64 || maximum.Load() > 4 || maximum.Load() < 2 {
		t.Fatalf("%d requests, up to %d concurrently", total.Load(), maximum.Load())
	}
}

func TestExitTrace(t *testing.T) {
	for _, tc := range []struct{ name, body, ip, cc string }{
		{"ipv4", "ip=8.8.8.8\ncolo=SJC\nloc=US\ntls=TLSv1.3\n", "8.8.8.8", "US"},
		{"ipv6", "loc=CH\r\nip=2606:4700:4700:0:0:0:0:1111\r\n", "2606:4700:4700::1111", "CH"},
		{"no country", "ip=1.1.1.1\ncolo=FRA\n", "1.1.1.1", ""},
		{"unknown", "ip=1.1.1.1\nloc=XX", "1.1.1.1", ""},
		{"tor", "ip=1.1.1.1\nloc=T1", "1.1.1.1", ""},
		{"malformed", "ip=1.1.1.1\nloc=DE<script>", "1.1.1.1", ""},
		{"duplicate", "ip=1.1.1.1\nip=8.8.8.8\nloc=DE", "", ""},
		{"local", "ip=192.168.1.1\nloc=DE", "", ""},
		{"html", "<html>blocked</html>", "", ""},
		{"too large", "ip=1.1.1.1\nloc=DE\n" + strings.Repeat("a", 8192), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, cc := readExitTrace(strings.NewReader(tc.body))
			if ip != tc.ip || cc != tc.cc {
				t.Fatalf("got %q %q", ip, cc)
			}
		})
	}
}
