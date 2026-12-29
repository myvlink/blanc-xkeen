package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ProbeResult struct {
	ExitIP    string `json:"exitIp,omitempty"`
	Country   string `json:"country,omitempty"`
	ID        string `json:"id"`
	Status    string `json:"status"`
	MS        int64  `json:"ms,omitempty"`
	HTTPCode  int    `json:"httpCode,omitempty"`
	Challenge bool   `json:"challenge,omitempty"`
}

type probeRunner struct {
	binary, stateDir, tmpDir string
	lookup                   func(context.Context, string, string) ([]netip.Addr, error)
}
type probeTarget struct {
	id       string
	outbound map[string]any
}

func runProbes(ctx context.Context, locations []Location, emit func(ProbeResult)) error {
	r := probeRunner{binary: "/opt/sbin/xray", stateDir: "/opt/etc/blanc-xkeen", tmpDir: "/tmp", lookup: net.DefaultResolver.LookupNetIP}
	return r.run(ctx, locations, emit)
}

const (
	probeHost    = "cp.cloudflare.com"
	probeTimeout = 6 * time.Second
)

var (
	errProbeStart   = errors.New("Не удалось запустить отдельный Xray для проверки. Проверьте установку Xray и свободную память.")
	errProbeConfig  = errors.New("Xray отклонил настройки части профилей. Проверьте подписку и версию Xray.")
	errProbeStopped = errors.New("Проверочный процесс Xray прервал работу. Повторите проверку.")
)

// Only pass fields supported by the subscription importer to the temporary
// process. In particular, never copy arbitrary dialer or download settings.
func (r probeRunner) prepare(ctx context.Context, l Location) (probeTarget, string) {
	if l.Reason != "" {
		return probeTarget{}, "unsupported"
	}
	var profile struct {
		Protocol string
		outboundProfile
	}
	if json.Unmarshal(l.Outbound, &profile) != nil || profile.Protocol != "vless" || len(profile.Settings.VNext) != 1 {
		return probeTarget{}, "error"
	}
	server := profile.Settings.VNext[0]
	if server.Address == "" || server.Port < 1 || server.Port > 65535 || len(server.Users) != 1 || server.Users[0].ID == "" {
		return probeTarget{}, "error"
	}
	addr, err := netip.ParseAddr(server.Address)
	domain := err != nil
	if domain {
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := r.lookup(lookupCtx, "ip", server.Address)
		if err != nil || len(ips) == 0 {
			return probeTarget{}, "failed"
		}
		for _, ip := range ips {
			if feedPublicIP(ip) {
				addr = ip
				break
			}
		}
	}
	if !feedPublicIP(addr) {
		return probeTarget{}, "unsupported"
	}

	s := profile.StreamSettings
	l.Network, l.Security = s.Network, s.Security
	q := url.Values{}
	switch s.Security {
	case "tls":
		tls := s.TLSSettings
		if tls.AllowInsecure {
			return probeTarget{}, "unsupported"
		}
		if domain && tls.ServerName == "" {
			tls.ServerName = server.Address
		}
		q.Set("sni", tls.ServerName)
		q.Set("fp", tls.Fingerprint)
		q.Set("alpn", strings.Join(tls.ALPN, ","))
	case "reality":
		reality := s.RealitySettings
		q.Set("sni", reality.ServerName)
		q.Set("fp", reality.Fingerprint)
		q.Set("pbk", reality.PublicKey)
		q.Set("sid", reality.ShortID)
		q.Set("spx", reality.SpiderX)
	default:
		return probeTarget{}, "unsupported"
	}
	switch s.Network {
	case "tcp":
	case "ws":
		q.Set("path", s.WSSettings.Path)
		q.Set("host", s.WSSettings.Host)
	case "grpc":
		q.Set("serviceName", s.GRPCSettings.ServiceName)
		q.Set("authority", s.GRPCSettings.Authority)
		if s.GRPCSettings.MultiMode {
			q.Set("mode", "multi")
		}
	case "xhttp":
		q.Set("path", s.XHTTPSettings.Path)
		q.Set("host", s.XHTTPSettings.Host)
		q.Set("mode", s.XHTTPSettings.Mode)
	default:
		return probeTarget{}, "unsupported"
	}
	stream := map[string]any{"network": s.Network, "security": s.Security}
	if l.streamSettings(q, stream) != "" {
		return probeTarget{}, "error"
	}
	user := server.Users[0]
	account := map[string]any{"id": user.ID, "flow": user.Flow, "level": 0, "encryption": "none"}
	peer := map[string]any{"address": addr.Unmap().String(), "port": server.Port, "users": []any{account}}
	return probeTarget{l.ID, map[string]any{
		"protocol": "vless", "settings": map[string]any{"vnext": []any{peer}}, "streamSettings": stream,
	}}, ""
}

func probeSocket(dir string, index int) string {
	return filepath.Join(dir, strconv.Itoa(index)+".sock")
}

func buildProbeConfig(dir string, targets []probeTarget) []byte {
	var inbounds, rules []any
	outbounds := []any{map[string]any{"tag": "block", "protocol": "blackhole"}}
	for i, t := range targets {
		in, out := "in-"+strconv.Itoa(i), "out-"+strconv.Itoa(i)
		inbounds = append(inbounds, map[string]any{
			"listen": probeSocket(dir, i), "protocol": "dokodemo-door", "tag": in,
			"settings": map[string]any{"network": "tcp", "address": probeHost, "port": 443},
		})
		t.outbound["tag"] = out
		outbounds = append(outbounds, t.outbound)
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{in}, "outboundTag": out})
	}
	config, _ := json.Marshal(map[string]any{
		"log":      map[string]string{"loglevel": "none"},
		"inbounds": inbounds, "outbounds": outbounds, "routing": map[string]any{"rules": rules},
	})
	return config
}

// The country describes the observed exit, not the Cloudflare edge (colo).
// Never send the raw trace, its other fields or unvalidated text to the UI.
func readExitTrace(body io.Reader) (string, string) {
	const maxTrace = 8192
	data, err := io.ReadAll(io.LimitReader(body, maxTrace+1))
	if err != nil || len(data) > maxTrace {
		return "", ""
	}
	var ip, country string
	seenLoc := false
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, found := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !found {
			continue
		}
		switch key {
		case "ip":
			addr, err := netip.ParseAddr(value)
			if ip != "" || err != nil || !feedPublicIP(addr) {
				return "", ""
			}
			ip = addr.Unmap().String()
		case "loc":
			if seenLoc {
				country = ""
				continue
			}
			seenLoc = true
			if len(value) == 2 && value != "XX" && value != "ZZ" && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z' {
				country = value
			}
		}
	}
	if ip == "" {
		return "", ""
	}
	return ip, country
}

func probeHTTPS(ctx context.Context, socket string, roots *x509.CertPool) ProbeResult {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, TLSHandshakeTimeout: probeTimeout,
	}
	defer transport.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+probeHost+"/cdn-cgi/trace", nil)
	client := http.Client{
		Transport: transport, Timeout: probeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	start := time.Now()
	response, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" && op.Net == "unix" {
			return ProbeResult{Status: "error"}
		}
		return ProbeResult{Status: "failed"}
	}
	defer response.Body.Close()
	// A verified HTTPS response proves the route works, even when the
	// destination challenges the exit IP. Never follow a redirect or solve a challenge.
	if response.StatusCode < 200 || response.StatusCode > 599 {
		return ProbeResult{Status: "failed"}
	}
	result := ProbeResult{Status: "ok", MS: max(1, elapsed.Milliseconds()), HTTPCode: response.StatusCode, Challenge: response.Header.Get("Cf-Mitigated") == "challenge"}
	if response.StatusCode == http.StatusOK && !result.Challenge {
		result.ExitIP, result.Country = readExitTrace(response.Body)
	}
	return result
}

// The same limit applies to DNS preparation and to HTTPS requests. The two
// phases never overlap, even when a subscription spans several batches.
func probeEach(ctx context.Context, n int, fn func(int)) {
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(4, n) {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() == nil {
					fn(i)
				}
			}
		})
	}
	for i := range n {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

func (r probeRunner) run(ctx context.Context, locations []Location, emit func(ProbeResult)) error {
	var mu sync.Mutex
	report := func(result ProbeResult) {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() == nil {
			emit(result)
		}
	}

	// Xray exits with code 23 for configuration errors. Six splits suffice
	// to isolate one invalid profile out of 64. A system failure is terminal.
	splits := 6
	var issue error
	for group := range slices.Chunk(locations, 64) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if issue == errProbeStart || issue == errProbeStopped {
			for _, l := range group {
				status := "error"
				if l.Reason != "" {
					status = "unsupported"
				}
				report(ProbeResult{ID: l.ID, Status: status})
			}
			continue
		}
		targets := make([]probeTarget, len(group))
		probeEach(ctx, len(group), func(i int) {
			target, status := r.prepare(ctx, group[i])
			if status != "" {
				report(ProbeResult{ID: group[i].ID, Status: status})
			} else {
				targets[i] = target
			}
		})
		ready := slices.DeleteFunc(targets, func(t probeTarget) bool { return t.outbound == nil })
		batches := [][]probeTarget{ready}
		for len(batches) != 0 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			batch := batches[0]
			batches = batches[1:]
			if len(batch) == 0 {
				continue
			}
			if issue != errProbeStart && issue != errProbeStopped {
				err := r.batch(ctx, batch, report)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err == nil {
					continue
				}
				if err == errProbeConfig && len(batch) > 1 && splits > 0 {
					splits--
					mid := len(batch) / 2
					batches = append(batches, batch[:mid], batch[mid:])
					continue
				}
				issue = err
				if err == errProbeStopped {
					continue
				} // Already reported every attempted route.
			}
			for _, target := range batch {
				report(ProbeResult{ID: target.id, Status: "error"})
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return issue
}

func (r probeRunner) batch(ctx context.Context, targets []probeTarget, emit func(ProbeResult)) error {
	// BusyBox pidof xray follows symlinks. Use a private hard link on
	// /opt so XKeen cannot mistake this process for its managed instance.
	work, err := os.MkdirTemp(r.stateDir, ".probe-")
	if err != nil {
		return errProbeStart
	}
	defer os.RemoveAll(work)
	binary := filepath.Join(work, "blanc-probe")
	if os.Link(r.binary, binary) != nil {
		return errProbeStart
	}
	if info, err := os.Lstat(binary); err != nil || !info.Mode().IsRegular() {
		return errProbeStart
	}
	dir, err := os.MkdirTemp(r.tmpDir, ".blanc-")
	if err != nil {
		return errProbeStart
	}
	defer os.RemoveAll(dir)

	proc, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(proc, binary, "run", "-format", "json", "-c", "stdin:")
	cmd.Dir = work
	cmd.Stdin = bytes.NewReader(buildProbeConfig(dir, targets))
	// Do not inherit XRAY_LOCATION_CONFDIR or any proxy settings.
	cmd.Env = []string{"SSL_CERT_FILE=/opt/etc/ssl/cert.pem", "XRAY_LOCATION_ASSET=/opt/etc/xray/dat", "GOMAXPROCS=2", "GOMEMLIMIT=32MiB"}
	defer bindProbeLifetime(cmd)()
	if cmd.Start() != nil {
		return errProbeStart
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
		cancel()
	}()
	defer func() {
		cancel()
		<-done
	}()

	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for i := 0; i < len(targets); {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			if cmd.ProcessState.ExitCode() == 23 {
				return errProbeConfig
			}
			return errProbeStart
		case <-timeout.C:
			return errProbeStart
		case <-poll.C:
			for i < len(targets) {
				info, err := os.Lstat(probeSocket(dir, i))
				if err != nil || info.Mode()&os.ModeSocket == 0 {
					break
				}
				i++
			}
		}
	}
	poll.Stop()
	var stopped atomic.Bool
	probeEach(ctx, len(targets), func(i int) {
		result := probeHTTPS(proc, probeSocket(dir, i), nil)
		if proc.Err() != nil || result.Status == "error" {
			stopped.Store(true)
			result = ProbeResult{Status: "error"}
		}
		result.ID = targets[i].id
		emit(result)
	})
	if stopped.Load() {
		return errProbeStopped
	}
	return nil
}
