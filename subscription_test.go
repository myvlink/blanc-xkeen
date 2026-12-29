package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testFeedUUID = "00000000-0000-4000-8000-000000000001"

// Deterministic, non-secret 32-byte fixture for Reality URI parsing.
var testFeedKey = func() string {
	var fixture [32]byte
	for i := range fixture {
		fixture[i] = byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(fixture[:])
}()

const testFeedURL = "vless://" + testFeedUUID + "@node.example.org:8443?"

var testFeedReality = "security=reality&sni=www.example.org&fp=chrome&pbk=" + testFeedKey + "&sid=af01"
var testFeedNode = testFeedURL + testFeedReality + "&type=raw&flow=xtls-rprx-vision&encryption=none&spx=%2Ftest%3Fa%3Db#🇫🇮%20Финляндия"

func TestFeedFormatsAndNames(t *testing.T) {
	text := testFeedNode + "\r\n\r\n" + testFeedURL + "security=tls&type=ws#%D0%A1%D0%A8%D0%90%20%2B%201\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	for name, source := range map[string]string{
		"plain": text, "base64": encoded, "wrapped": encoded[:42] + "\n" + encoded[42:],
		"base64url": base64.RawURLEncoding.EncodeToString([]byte(text)),
	} {
		t.Run(name, func(t *testing.T) {
			nodes, err := fetchFeed(t.Context(), " \n"+source+"\n")
			if err != nil || len(nodes) != 2 {
				t.Fatalf("expected two locations, got %d (%v)", len(nodes), err)
			}
			if nodes[0].Name != "🇫🇮 Финляндия" || nodes[1].Name != "США + 1" ||
				nodes[0].Reason != "" || nodes[1].Reason != "" || nodes[0].ID == "" || nodes[0].ID == nodes[1].ID {
				t.Fatalf("unexpected names, support or IDs: %s", feedPublicJSON(t, nodes))
			}
			if nodes[0].Network != "tcp" || nodes[0].Security != "reality" || nodes[1].Network != "ws" || nodes[1].Security != "tls" {
				t.Fatal("transport or security mismatch")
			}
		})
	}
}

func feedPublicJSON(t *testing.T, data any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestFeedRealityOutbound(t *testing.T) {
	nodes, err := parseFeed([]byte(testFeedNode))
	if err != nil || len(nodes) != 1 {
		t.Fatalf("expected one location, got %d (%v)", len(nodes), err)
	}
	const want = `{
		"tag":"vless-reality", "protocol":"vless",
		"settings":{"vnext":[{"address":"node.example.org","port":8443,"users":[{
			"id":"00000000-0000-4000-8000-000000000001","flow":"xtls-rprx-vision","encryption":"none","level":0
		}]}]},
		"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
			"serverName":"www.example.org","fingerprint":"chrome","publicKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
			"shortId":"af01","spiderX":"/test?a=b"
		}}
	}`
	var got, expected any
	if json.Unmarshal(nodes[0].Outbound, &got) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(got, expected) {
		t.Fatalf("wrong outbound for the sample location: %s", nodes[0].Outbound)
	}
}

func TestFeedTransportOptions(t *testing.T) {
	for _, tt := range []struct{ query, key, settings string }{
		{"security=tls&type=ws&path=%2Fws&host=edge.example.org", "wsSettings", `{"path":"/ws","host":"edge.example.org"}`},
		{"security=tls&sni=www.example.org&fp=chrome&alpn=h2%2Chttp%2F1.1", "tlsSettings", `{"serverName":"www.example.org","fingerprint":"chrome","alpn":["h2","http/1.1"]}`},
		{testFeedReality + "&type=xhttp&path=%2Fpush&mode=stream-up&host=edge.example.org", "xhttpSettings", `{"path":"/push","host":"edge.example.org","mode":"stream-up"}`},
		{testFeedReality + "&type=grpc&serviceName=Sample&mode=multi&authority=edge.example.org", "grpcSettings", `{"serviceName":"Sample","multiMode":true,"authority":"edge.example.org"}`},
	} {
		t.Run(tt.key, func(t *testing.T) {
			nodes, err := parseFeed([]byte(testFeedURL + tt.query))
			if err != nil || len(nodes) != 1 || nodes[0].Reason != "" {
				t.Fatalf("unsupported transport (%v)", err)
			}
			var result struct{ StreamSettings map[string]any }
			var expected any
			if json.Unmarshal(nodes[0].Outbound, &result) != nil || json.Unmarshal([]byte(tt.settings), &expected) != nil ||
				!reflect.DeepEqual(result.StreamSettings[tt.key], expected) {
				t.Errorf("incorrect settings: %v", result.StreamSettings[tt.key])
			}
		})
	}
}

func TestFeedUnsupportedLocationsStayVisible(t *testing.T) {
	links := []string{
		testFeedURL + "security=none#A", testFeedURL + "type=kcp&security=tls#B",
		testFeedURL + "security=reality&sni=missing-key.example.org#C",
		testFeedURL + "security=tls&type=grpc#D", testFeedURL + "security=tls&allowInsecure=1#E",
		testFeedURL + "type=xhttp&security=tls&extra=%7B%7D#F", testFeedURL + "security=tls&encryption=unknown#G",
		testFeedURL + testFeedReality + "&type=ws#H", "trojan://secret@node.example.org:443#I",
		testFeedURL + "security=tls&type=tcp&security=none#J",
		testFeedURL + "type=ws&security=tls&host=edge.example.org%0D%0AInjected%3Ax#K",
		testFeedURL + "type=xhttp&security=tls&mode=unexpected#L",
		testFeedURL + "security=tls&flow=unsupported#M", "vless://bad@node.example.org:65536?security=tls#N",
		"anytls://secret@node.example.org:443#O", "wireguard://secret@node.example.org:443#P",
		testFeedURL + "security=tls&type=grpc&serviceName=abc&mode=other#Q",
		"vless://" + strings.Repeat("z", 36) + "@node.example.org:443?security=tls#R",
		testFeedURL + "security=reality&sni=www.example.org&pbk=" + testFeedKey + "&sid=ab1#S",
		testFeedNode,
	}
	nodes, err := parseFeed([]byte(strings.Join(links, "\n")))
	if err != nil || len(nodes) != len(links) {
		t.Fatalf("lost part of the subscription: %d (%v)", len(nodes), err)
	}
	for i, node := range nodes[:len(nodes)-1] {
		if node.Name != string(rune('A'+i)) || node.Reason == "" || len(node.Outbound) != 0 || node.ID == "" {
			t.Errorf("unsupported entry %d: %s", i, feedPublicJSON(t, node))
		}
	}
	if nodes[len(nodes)-1].Reason != "" {
		t.Error("valid entry became unavailable")
	}
}

func TestFeedNoSecretsInMetadata(t *testing.T) {
	links := []string{testFeedNode, testFeedURL + "security=tls", testFeedURL + "security=tls#" + testFeedUUID,
		testFeedURL + "security=tls#vless%3A%2F%2Fsecret", testFeedURL + "type=secret&security=secret#Франция",
		"vless://user:secret@node.example.org:443?security=tls#secret",
		testFeedURL + testFeedReality + "#af01", testFeedURL + testFeedReality + "#node.example.org",
		testFeedURL + testFeedReality + "#www.example.org"}
	nodes, err := parseFeed([]byte(strings.Join(links, "\n")))
	if err != nil || len(nodes) != len(links) {
		t.Fatalf("missing entries (%v)", err)
	}
	data := feedPublicJSON(t, nodes)
	for _, key := range []string{"vless://", "secret", testFeedUUID, testFeedKey, "node.example.org", "www.example.org", "af01", "streamSettings"} {
		if strings.Contains(data, key) {
			t.Errorf("secret %q in browser response", key)
		}
	}
}

func TestFeedStableIDsAndDuplicates(t *testing.T) {
	other := strings.Replace(testFeedNode, "node.example.org", "second.example.org", 1)
	first, err := parseFeed([]byte(testFeedNode + "\n" + other + "\n" + testFeedNode))
	second, err2 := parseFeed([]byte(other + "\n" + testFeedNode))
	if err != nil || err2 != nil || len(first) != 3 || len(second) != 2 || first[0].ID == first[2].ID ||
		first[1].ID == first[0].ID || first[1].ID != second[0].ID || first[0].ID != second[1].ID {
		t.Fatal("IDs must distinguish duplicates and survive reordering")
	}
}

func TestFeedRejectsEmptyAndOversize(t *testing.T) {
	for name, source := range map[string]string{
		"empty": "  \n", "invalid": "broken secret", "html": "<html>https://example.org</html>", "encoded-empty": "IAo=", "invalid-utf8": "/w==",
		"oversized":  testFeedNode + strings.Repeat(" ", 2<<20),
		"long-entry": testFeedNode + strings.Repeat("a", 16<<10),
		"many":       strings.Repeat(testFeedNode+"\n", 2049),
	} {
		t.Run(name, func(t *testing.T) {
			if nodes, err := parseFeed([]byte(source)); err == nil || len(nodes) != 0 || strings.Contains(err.Error(), "secret") {
				t.Fatalf("unsafe result (%v)", err)
			}
		})
	}
}

func TestFeedPublicAddresses(t *testing.T) {
	for _, ip := range []string{"0.0.0.1", "10.0.0.1", "127.0.0.1", "100.64.1.1", "169.254.169.254", "172.16.0.1", "192.168.1.1",
		"192.0.0.99", "192.0.2.10", "192.88.99.1", "198.18.0.1", "198.51.100.12", "203.0.113.12", "224.0.0.1", "255.255.255.254",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:10.1.2.3", "64:ff9b::7f00:1", "fd00::1", "fe80::1%en0", "2001:db8::1", "2002::1", "3fff::1", "ff01::1"} {
		if feedPublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("admitted %s", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !feedPublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("rejected %s", ip)
		}
	}
}

func TestFeedBlocksBeforeDial(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, link := range []string{"http://" + listener.Addr().String() + "/secret", "https://" + listener.Addr().String() + "/secret",
		fmt.Sprintf("https://localhost:%d/secret", listener.Addr().(*net.TCPAddr).Port),
		"https://127.0.0.1:bad/secret", "https://secret@127.0.0.1/", "http://example.org/secret"} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		nodes, err := fetchFeed(ctx, link)
		cancel()
		if err == nil || len(nodes) != 0 || strings.Contains(err.Error(), "secret") {
			t.Errorf("unsafe response: %v", err)
		}
	}
	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("TCP connection reached a local listener")
	}
}

func TestFeedHTTPSResponses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if r.Referer() != "" {
				t.Error("source URL leaked in Referer")
			}
			fmt.Fprint(w, testFeedNode)
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/downgrade":
			http.Redirect(w, r, "http://"+r.Host+"/ok", http.StatusFound)
		case "/oversize":
			fmt.Fprint(w, testFeedNode+strings.Repeat(" ", 2<<20))
		default:
			http.Error(w, "secret", http.StatusForbidden)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/ok", "/redirect", "/downgrade", "/oversize", "/denied"} {
		t.Run(path, func(t *testing.T) {
			nodes, err := readFeedURL(t.Context(), server.URL+path+"?token=secret", server.Client().Transport)
			if path == "/ok" || path == "/redirect" {
				if err != nil || len(nodes) != 1 || nodes[0].Name != "🇫🇮 Финляндия" {
					t.Fatalf("HTTPS failed: %v", err)
				}
			} else if err == nil || len(nodes) != 0 || strings.Contains(err.Error(), "secret") {
				t.Errorf("unsafe result (%v)", err)
			}
		})
	}
}

func TestFeedSanitizesNamesAcrossAllLocations(t *testing.T) {
	const otherUUID = "abcdef01-abcd-4567-89ab-0123456789ab"
	other := "vless://" + otherUUID + "@other.example.org:443?security=reality&sni=front.example.org&pbk=" + testFeedKey + "&sid=ad"
	labels := []string{
		strings.ToUpper(otherUUID), strings.ReplaceAll(otherUUID, "-", ""),
		"Нидерланды " + strings.ToUpper(strings.ReplaceAll(otherUUID, "-", "")),
		"Finland " + otherUUID, "Finland " + testFeedKey, "Finland OTHER.example.org",
		"Node (AD)", "Node-ad", "Finland front.example.org", "Finland 1234567890abcdef1234567890abcdef",
	}
	for i, label := range labels {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			nodes, err := parseFeed([]byte(testFeedURL + "security=tls#" + label + "\n" + other + "#Canada"))
			if err != nil || len(nodes) != 2 {
				t.Fatalf("wrong list (%v)", err)
			}
			if strings.Contains(strings.ToLower(feedPublicJSON(t, nodes)), strings.ToLower(label)) || nodes[0].Name == "" || nodes[1].Name != "Canada" {
				t.Fatal("credential leaked in a label or a country name was hidden")
			}
		})
	}
}

func TestFeedMasksTransportTokensAcrossLocations(t *testing.T) {
	for _, tc := range []struct{ name, query string }{
		{"grpc", "security=tls&type=grpc&serviceName=private-AbC_123"},
		{"ws", "security=tls&type=ws&path=%2Fws%2Fprivate-AbC_123%2F"},
		{"xhttp", "security=tls&type=xhttp&path=%2Fapi%3Fid%3Dprivate-AbC_123%26v%3D1"},
		{"reality", testFeedReality + "&spx=%2Ftest%2Fprivate-AbC_123%3Fx%3Dy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes, err := parseFeed([]byte(testFeedURL + "security=tls#Paris-PRIVATE-abc_123\n" +
				testFeedURL + tc.query + "#private-AbC_123\n" +
				testFeedURL + tc.query + "#Berlin / WS / API / Test"))
			if err != nil || len(nodes) != 3 || nodes[1].Reason != "" {
				t.Fatalf("invalid transport fixture: %v", err)
			}
			if nodes[0].Name != "Сервер №1" || nodes[1].Name != "Сервер №2" || nodes[2].Name != "Berlin / WS / API / Test" {
				t.Fatal("transport token leaked or normal name removed")
			}
		})
	}
}

func TestFeedIgnoresShortTransportSegments(t *testing.T) {
	nodes, err := parseFeed([]byte(testFeedURL + "security=tls&type=grpc&serviceName=grpc#USA / gRPC\n" +
		testFeedURL + testFeedReality + "&spx=%2F&type=xhttp&path=%2Fxhttp%2F#USA / XHTTP"))
	if err != nil || len(nodes) != 2 || nodes[0].Name != "USA / gRPC" || nodes[1].Name != "USA / XHTTP" {
		t.Fatal("short service names or root paths hid a location")
	}
}

func TestFeedBOMBeforeFormatAndInsideBase64(t *testing.T) {
	const bom = "\uFEFF"
	plain := base64.StdEncoding.EncodeToString([]byte(testFeedNode))
	encoded := base64.StdEncoding.EncodeToString([]byte(bom + testFeedNode))
	for i, source := range []string{bom + testFeedNode, bom + plain, " \n" + bom + plain, encoded, bom + encoded} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			nodes, err := fetchFeed(t.Context(), source)
			if err != nil || len(nodes) != 1 || nodes[0].Name != "🇫🇮 Финляндия" || nodes[0].Reason != "" {
				t.Fatalf("lost the first location (%v)", err)
			}
		})
	}
}

func TestFeedShortIDOnlyMatchesWholeToken(t *testing.T) {
	link := strings.Replace(testFeedURL+testFeedReality, "sid=af01", "sid=deca", 1)
	nodes, err := parseFeed([]byte(link + "#USA - Decatur\n" + link + "#USA - DECA"))
	if err != nil || len(nodes) != 2 || nodes[0].Name != "USA - Decatur" || nodes[1].Name == "USA - DECA" {
		t.Fatal("the city name and the short ID must remain distinguishable")
	}
}

func TestFeedMasksEmbeddedRealityIDAndExactShortUser(t *testing.T) {
	for _, sid := range []string{"1234abcd56789abc", "1234ab"} {
		t.Run(fmt.Sprintf("sid-%d", len(sid)), func(t *testing.T) {
			link := strings.Replace(testFeedURL+testFeedReality, "sid=af01", "sid="+sid, 1)
			nodes, err := parseFeed([]byte(link + "#Finland" + sid))
			if err != nil || len(nodes) != 1 || nodes[0].Reason != "" || nodes[0].Name == "" || strings.Contains(nodes[0].Name, sid) {
				t.Fatal("a longer Reality ID must be masked even without a separator")
			}
		})
	}
	t.Run("hyphenated-user", func(t *testing.T) {
		nodes, err := parseFeed([]byte("vless://a-b@node.example.org:443?security=tls#a-b"))
		if err != nil || len(nodes) != 1 || nodes[0].Reason != "" || nodes[0].Name == "" || nodes[0].Name == "a-b" {
			t.Fatal("a complete short user ID must be masked regardless of punctuation")
		}
	})
}
