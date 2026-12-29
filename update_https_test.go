package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A TLS rejection writes an alert while the server is still finishing
// its handshake. Buffer the incoming flight on our synchronous net.Pipe.
type bufferedPanelConn struct {
	net.Conn
	in *bufio.Reader
}

func (c bufferedPanelConn) Read(p []byte) (int, error) { return c.in.Read(p) }

func TestUpdatePanelHTTPSVerifiesLocalCertificateAndResponse(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "etc/blanc-xkeen")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	home := testLAN()
	cert, err := certificate(state, home.Address)
	if err != nil {
		t.Fatal(err)
	}
	other, err := certificate(t.TempDir(), home.Address)
	if err != nil {
		t.Fatal(err)
	}
	const ok = "200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store"
	for _, tc := range []struct {
		name, host, response string
		cert                 tls.Certificate
		want                 bool
	}{
		{"expected panel", home.host(), ok, cert, true},
		{"other service", home.host(), "200 OK", cert, false},
		{"redirect", home.host(), "302 Found\r\nLocation: https://example.invalid", cert, false},
		{"HTTP error", home.host(), "503 Unavailable", cert, false},
		{"different certificate", home.host(), ok, other, false},
		{"different address", "192.168.1.2:9443", ok, cert, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done := make(chan struct{})
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				if address != tc.host || network != "tcp" {
					t.Errorf("unexpected destination %s %s", network, address)
				}
				client, server := net.Pipe()
				go func() {
					defer close(done)
					defer server.Close()
					_ = server.SetDeadline(time.Now().Add(time.Second))
					conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{tc.cert}})
					req, err := http.ReadRequest(bufio.NewReader(conn))
					if err != nil {
						return
					}
					if !tc.want && tc.response == ok {
						t.Error("HTTP sent after a certificate mismatch")
					}
					if req.Method != "HEAD" || req.Host != tc.host || req.URL.Path != "/" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
						t.Errorf("unexpected health request: %v", req)
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 "+tc.response+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}()
				return bufferedPanelConn{client, bufio.NewReaderSize(client, 32<<10)}, nil
			}
			if got := probePanelHTTPS(ctx, root, tc.host, dial); got != tc.want {
				t.Fatalf("health=%t", got)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("no TLS exchange")
			}
		})
	}
}
