package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxFeedBytes     = 2 << 20
	maxFeedLink      = 16 << 10
	maxFeedLocations = 2048
)

type Location struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Network  string          `json:"network"`
	Security string          `json:"security"`
	Reason   string          `json:"reason,omitempty"`
	Outbound json.RawMessage `json:"-"`
}

// IsGlobalUnicast includes private, shared, reserved and documentation ranges.
// Restrict IPv6 to globally assigned unicast space, excluding tunnels and
// special-purpose prefixes. See the IANA IPv4 and IPv6 special registries.
var feedSpecialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var feedGlobalV6 = netip.MustParsePrefix("2000::/3")

func feedPublicIP(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !feedGlobalV6.Contains(ip)) {
		return false
	}
	for _, prefix := range feedSpecialRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func cleanFeedText(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
}

func fetchFeed(ctx context.Context, link string) ([]Location, error) {
	if len(link) > maxFeedBytes {
		return nil, errors.New("Подписка превышает 2 МиБ")
	}
	link = cleanFeedText(link)
	scheme, _, _ := strings.Cut(link, "://")
	if !strings.EqualFold(scheme, "https") {
		return parseFeed([]byte(link))
	}

	// Control runs on each resolved numeric address immediately before
	// connect(2), including retries, IPv6 fallback and redirected requests.
	dialer := net.Dialer{Timeout: 8 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
		peer, err := netip.ParseAddrPort(addr)
		if err != nil || !feedPublicIP(peer.Addr()) {
			return errors.New("адрес подписки не является публичным")
		}
		return nil
	}}
	transport := &http.Transport{
		DialContext: dialer.DialContext, TLSHandshakeTimeout: 8 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	return readFeedURL(ctx, link, transport)
}

func readFeedURL(ctx context.Context, link string, transport http.RoundTripper) ([]Location, error) {
	valid := func(u *url.URL) bool {
		return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(u.String()) <= maxFeedLink
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil || !valid(req.URL) {
		return nil, errors.New("Проверьте HTTPS-ссылку подписки")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	client := http.Client{
		Timeout: 20 * time.Second, Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 4 || !valid(next.URL) {
				return http.ErrUseLastResponse
			}
			next.Header.Del("Referer")
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// The underlying error can contain the complete subscription URL.
		return nil, errors.New("Не удалось загрузить подписку. Проверьте HTTPS-ссылку и подключение к интернету.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Сервер подписки вернул код %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, errors.New("Не удалось прочитать подписку полностью")
	}
	return parseFeed(body)
}

var feedScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*$`)
var feedUUID = regexp.MustCompile(`(?i)[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}`)

func parseFeed(data []byte) ([]Location, error) {
	if len(data) > maxFeedBytes {
		return nil, errors.New("Подписка превышает 2 МиБ")
	}
	text := cleanFeedText(string(data))
	if !strings.Contains(text, "://") {
		s := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "+", "_", "/").Replace(text)
		encoding := base64.RawStdEncoding
		if strings.HasSuffix(s, "=") {
			encoding = base64.StdEncoding
		}
		decoded, err := encoding.DecodeString(s)
		if err != nil {
			return nil, errors.New("Вставьте HTTPS-ссылку подписки, Base64 или ссылки VLESS")
		}
		text = cleanFeedText(string(decoded))
	}
	if !utf8.ValidString(text) {
		return nil, errors.New("Неверная кодировка подписки")
	}
	var locations []Location
	credentials := feedCredentials{tokens: make(map[string]bool)}
	counts := make(map[string]int)
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		protocol, _, ok := strings.Cut(line, "://")
		if !ok || !feedScheme.MatchString(protocol) {
			continue
		}
		switch strings.ToLower(protocol) {
		case "http", "https", "ftp", "file", "javascript", "data":
			continue
		}
		if len(line) > maxFeedLink {
			return nil, errors.New("Одна из ссылок длиннее 16 КиБ")
		}
		if len(locations) >= maxFeedLocations {
			return nil, errors.New("В подписке больше 2048 локаций")
		}
		hash := sha256.Sum256([]byte(line))
		id := hex.EncodeToString(hash[:16])
		counts[id]++
		if counts[id] > 1 {
			id += "-" + strconv.Itoa(counts[id])
		}
		node := Location{ID: id}
		node.Reason = node.importLink(line, &credentials)
		locations = append(locations, node)
	}
	if len(locations) == 0 {
		return nil, errors.New("В подписке нет локаций. Проверьте ссылку или вставленный текст.")
	}
	credentials.sanitizeNames(locations)
	return locations, nil
}

// A label can expose credentials from a later record. Collect them first and
// check all labels in a second pass without scanning each record for each name.
type feedCredentials struct {
	tokens       map[string]bool
	replacements []string
}

func (c *feedCredentials) collect(u *url.URL, q url.Values) {
	password, _ := u.User.Password()
	values := []string{u.User.Username(), password, u.Hostname()}
	// Reality IDs shorter than six characters are tokens. A match inside a city or country such
	// as "ad" in "Canada" or "deca" in "Decatur" must leave the label intact.
	for _, sid := range q["sid"] {
		if len(sid) >= 6 {
			values = append(values, sid)
		} else if sid != "" {
			c.tokens[strings.ToLower(sid)] = true
		}
	}
	for _, key := range []string{"sni", "host", "authority", "pbk"} {
		values = append(values, q[key]...)
	}
	for _, key := range []string{"serviceName", "path", "spx"} {
		c.collectTransport(q[key]...)
	}
	for _, value := range values {
		value = strings.ToLower(value)
		if value == "" || feedUUID.MatchString(value) {
			continue
		}
		if len(value) < 4 {
			c.tokens[value] = true
		} else {
			c.replacements = append(c.replacements, value, "")
		}
	}
}

// Transport paths can embed tokens in a segment or query value. Ignore
// separators and short service names such as ws, grpc and xhttp.
func (c *feedCredentials) collectTransport(values ...string) {
	for _, value := range values {
		for _, segment := range strings.FieldsFunc(value, func(r rune) bool {
			return strings.ContainsRune("/?#&;=", r)
		}) {
			if utf8.RuneCountInString(segment) >= 6 {
				c.replacements = append(c.replacements, strings.ToLower(segment), "")
			}
		}
	}
}

func (c *feedCredentials) sanitizeNames(locations []Location) {
	filter := strings.NewReplacer(c.replacements...)
	for i := range locations {
		name := strings.ToLower(locations[i].Name)
		if name == "" || !utf8.ValidString(locations[i].Name) || utf8.RuneCountInString(name) > 160 ||
			strings.IndexFunc(name, unicode.IsControl) >= 0 || strings.Contains(name, "://") ||
			c.tokens[name] || feedUUID.MatchString(name) || filter.Replace(name) != name {
			locations[i].Name = fmt.Sprintf("Сервер №%d", i+1)
			continue
		}
		for _, token := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if c.tokens[token] {
				locations[i].Name = fmt.Sprintf("Сервер №%d", i+1)
				break
			}
		}
	}
}

func (l *Location) importLink(line string, credentials *feedCredentials) string {
	const invalid = "Некорректная ссылка VLESS"
	u, err := url.Parse(line)
	if err != nil {
		return invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	credentials.collect(u, q)
	if err != nil {
		return invalid
	}
	l.Name = strings.TrimSpace(u.Fragment)
	if u.Scheme != "vless" {
		return "Поддерживаются только ссылки VLESS"
	}
	user := u.User.Username()
	_, hasPassword := u.User.Password()
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || u.Hostname() == "" || user == "" || hasPassword ||
		!utf8.ValidString(user) || strings.IndexFunc(user, unicode.IsControl) >= 0 || (len(user) > 30 && feedUUID.FindString(user) != user) {
		return invalid
	}
	for _, values := range q {
		if len(values) != 1 || !utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return invalid
		}
	}
	switch network := q.Get("type"); network {
	case "", "raw", "tcp":
		l.Network = "tcp"
	case "ws", "grpc", "xhttp":
		l.Network = network
	default:
		return "Этот транспорт пока не поддерживается"
	}
	switch security := q.Get("security"); security {
	case "tls", "reality":
		l.Security = security
	default:
		return "Требуется TLS или Reality"
	}
	for _, key := range []string{"allowInsecure", "insecure", "skip-cert-verify"} {
		if v := q.Get(key); v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return "Проверку сертификата TLS отключить нельзя"
		}
	}
	for _, key := range []string{"encryption", "headerType"} {
		if v := q.Get(key); v != "" && v != "none" {
			return "Не поддерживаются параметры шифрования или заголовка"
		}
	}
	for _, key := range []string{"extra", "ech", "pqv", "mldsa65Verify", "pinnedPeerCertificateChainSha256", "pinSHA256"} {
		if q.Get(key) != "" {
			return "Не поддерживаются дополнительные параметры соединения"
		}
	}
	flow := q.Get("flow")
	if flow != "" && (l.Network != "tcp" || (flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443")) {
		return "Не поддерживается режим flow для этого транспорта"
	}
	stream := map[string]any{"network": l.Network, "security": l.Security}
	if reason := l.streamSettings(q, stream); reason != "" {
		return reason
	}
	account := map[string]any{"id": user, "flow": flow, "level": 0, "encryption": "none"}
	server := map[string]any{"address": u.Hostname(), "port": port, "users": []any{account}}
	l.Outbound, err = json.Marshal(map[string]any{
		"tag": "vless-reality", "protocol": "vless",
		"settings": map[string]any{"vnext": []any{server}}, "streamSettings": stream,
	})
	if err != nil {
		return invalid
	}
	return ""
}

func (l *Location) streamSettings(q url.Values, stream map[string]any) string {
	sni, fp := q.Get("sni"), q.Get("fp")
	if l.Security == "reality" {
		key, err := base64.RawURLEncoding.DecodeString(q.Get("pbk"))
		if err != nil || len(key) != 32 || sni == "" {
			return "Для Reality нужны корректный публичный ключ и SNI"
		}
		if sid, err := hex.DecodeString(q.Get("sid")); err != nil || len(sid) > 8 {
			return "Некорректный короткий идентификатор Reality"
		}
		if fp == "" {
			fp = "chrome"
		}
		spx := q.Get("spx")
		if spx == "" {
			spx = "/"
		}
		stream["realitySettings"] = map[string]string{
			"serverName": sni, "fingerprint": fp, "publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": spx,
		}
	} else {
		tls := map[string]any{"serverName": sni, "fingerprint": fp}
		if alpn := q.Get("alpn"); alpn != "" {
			tls["alpn"] = strings.Split(alpn, ",")
		}
		stream["tlsSettings"] = tls
	}
	path, host, mode := q.Get("path"), q.Get("host"), q.Get("mode")
	if path == "" {
		path = "/"
	}
	switch l.Network {
	case "ws":
		if l.Security != "tls" {
			return "Для WebSocket требуется TLS"
		}
		stream["wsSettings"] = map[string]string{"path": path, "host": host}
	case "xhttp":
		switch mode {
		case "":
			mode = "auto"
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			return "Не поддерживается режим XHTTP"
		}
		stream["xhttpSettings"] = map[string]string{"path": path, "host": host, "mode": mode}
	case "grpc":
		if q.Get("serviceName") == "" {
			return "Отсутствует имя службы gRPC"
		}
		if mode != "" && mode != "gun" && mode != "multi" {
			return "Не поддерживается режим gRPC"
		}
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName"), "multiMode": mode == "multi", "authority": q.Get("authority")}
	}
	return ""
}
