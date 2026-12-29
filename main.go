package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// Apple limits locally trusted TLS server certificates to 825 days,
	// measured from NotBefore (including our one-day clock skew allowance).
	maxPanelCertLifetime = 825 * 24 * time.Hour
	panelCertLifetime    = 800 * 24 * time.Hour
)

func randomToken() string {
	var token [24]byte
	rand.Read(token[:])
	return base64.RawURLEncoding.EncodeToString(token[:])
}

func readPrivateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("ожидался обычный файл")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(path)
}

func passwordFile(dir string) (string, error) {
	path := filepath.Join(dir, "password")
	raw, err := readPrivateFile(path)
	if os.IsNotExist(err) {
		value := randomToken()
		return value, atomicWrite(path, []byte(value+"\n"), 0600)
	}
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if decoded, err := base64.RawURLEncoding.Strict().DecodeString(value); err != nil || len(decoded) != 24 || len(value) != 32 {
		return "", errors.New("повреждён файл пароля")
	}
	return value, nil
}

// Keep the private key across renewals, including recovery after a first-boot interruption.
func certificate(dir, address string) (tls.Certificate, error) {
	var empty tls.Certificate
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return empty, errHome
	}
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	keyData, err := readPrivateFile(keyPath)
	if os.IsNotExist(err) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return empty, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return empty, err
		}
		keyData = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := atomicWrite(keyPath, keyData, 0600); err != nil {
			return empty, err
		}
	} else if err != nil {
		return empty, err
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return empty, errors.New("повреждён ключ HTTPS")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return empty, err
	}

	now := time.Now()
	certData, err := readPrivateFile(certPath)
	if err == nil {
		pair, err := tls.X509KeyPair(certData, keyData)
		if err == nil && pair.Leaf != nil && pair.Leaf.VerifyHostname(address) == nil &&
			pair.Leaf.NotAfter.Sub(pair.Leaf.NotBefore) <= maxPanelCertLifetime &&
			!now.Before(pair.Leaf.NotBefore) && now.Add(30*24*time.Hour).Before(pair.Leaf.NotAfter) {
			return pair, nil
		}
	} else if !os.IsNotExist(err) {
		return empty, err
	}
	notBefore := now.Add(-24 * time.Hour)
	tmpl := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "BlancVPN · XKeen"},
		NotBefore: notBefore, NotAfter: notBefore.Add(panelCertLifetime),
		IPAddresses: []net.IP{net.IP(ip.AsSlice())}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return empty, err
	}
	certData = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := atomicWrite(certPath, certData, 0600); err != nil {
		return empty, err
	}
	return tls.X509KeyPair(certData, keyData)
}

func panelServer(p *panel) *http.Server {
	return &http.Server{Addr: p.host, Handler: p, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
}

type lanListener struct {
	net.Listener
	prefix netip.Prefix
}

func (l lanListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err == nil && l.prefix.Contains(peer.Addr()) {
			return conn, nil
		}
		conn.Close()
	}
}

func (d routerDiscovery) listenHome(ctx context.Context, listen func(string, string) (net.Listener, error), retry time.Duration) (net.Listener, routerProfile, error) {
	for {
		profile, _, err := d.home(ctx)
		if err == nil && ctx.Err() == nil {
			listener, err := listen("tcp4", profile.host())
			if !errors.Is(err, syscall.EADDRNOTAVAIL) {
				return listener, profile, err
			}
		}
		// Home may still be coming up, or it moved before bind. Always
		// obtain a fresh snapshot before another attempt.
		select {
		case <-ctx.Done():
			return nil, routerProfile{}, ctx.Err()
		case <-time.After(retry):
		}
	}
}

func run(ctx context.Context, guard *Guard, listen func(string, string) (net.Listener, error)) error {
	listener, profile, err := guard.discovery().listenHome(ctx, listen, 3*time.Second)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if err != nil {
		return err
	}
	defer listener.Close()
	// Home can appear after all early S04 retries. Recover only saved intent
	// and keep the dashboard available for diagnostics if recovery fails.
	_ = guard.Ensure()
	app, err := newPanel(newConfigManager(guard), profile)
	if err != nil {
		return err
	}
	cert, err := certificate(app.config.StateDir, profile.Address)
	if err != nil {
		return err
	}
	return app.serve(ctx, listener, cert)
}

func (app *panel) serve(ctx context.Context, listener net.Listener, cert tls.Certificate) error {
	// Shutdown waits for HTTP handlers, not the detached probe. Also handle
	// an unexpected listener failure with requests still in flight.
	defer func() {
		app.operation.Lock()
		defer app.operation.Unlock()
		app.closing = true
		app.job.stop()
	}()
	srv := panelServer(app)
	srv.TLSConfig.Certificates = []tls.Certificate{cert}
	stopped := make(chan error, 1)
	go func() { stopped <- srv.ServeTLS(lanListener{listener, app.lan}, "", "") }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		// Do not interrupt an in-progress restart or its automatic rollback.
		timeout, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		return srv.Shutdown(timeout)
	}
}

func (d routerDiscovery) detectCommand(args []string, out, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "detect" {
		fmt.Fprintln(stderr, "Запустите blanc-xkeen [detect | guard {status|ensure|on|off|boot-on|boot-off}]")
		return 2
	}
	profile, err := d.discover(context.Background())
	if json.NewEncoder(out).Encode(profile) != nil || err != nil {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) == 2 && os.Args[1] == "update-worker" {
			os.Exit(updateWorkerCommand())
		}
		if os.Args[1] == "guard" {
			os.Exit(guardCommand(os.Args[2:]))
		}
		os.Exit(newGuard().discovery().detectCommand(os.Args[1:], os.Stdout, os.Stderr))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if run(ctx, newGuard(), net.Listen) != nil {
		log.Fatal("Не удалось запустить или завершить работу панели BlancVPN")
	}
}
