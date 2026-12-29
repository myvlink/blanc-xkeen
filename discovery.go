package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type routerProfile struct {
	Arch        string `json:"arch"`
	Address     string `json:"address,omitempty"`
	Prefix      int    `json:"prefix,omitempty"`
	Bridge      string `json:"bridge,omitempty"`
	URL         string `json:"url,omitempty"`
	Policy      string `json:"policy,omitempty"`
	PolicyName  string `json:"policyName,omitempty"`
	Mark        string `json:"mark,omitempty"`
	Table4      uint32 `json:"table4,omitempty"`
	Table6      uint32 `json:"table6,omitempty"`
	WAN         string `json:"wan,omitempty"`
	PolicyError string `json:"policyError,omitempty"`
	WANError    string `json:"wanError,omitempty"`
	Error       string `json:"error,omitempty"`
}

type routerDiscovery struct {
	transport     http.RoundTripper
	run           func(stdin, name string, args ...string) (string, error)
	sysNet, xkeen string
}

func (g *Guard) discovery() routerDiscovery {
	return routerDiscovery{transport: g.transport, run: g.run, sysNet: g.sysNet, xkeen: g.xkeen}
}

func entwareArch(arch string) string {
	switch arch {
	case "arm64":
		return "aarch64-3.10"
	case "mips":
		return "mips-3.4"
	case "mipsle":
		return "mipsel-3.4"
	default:
		return arch
	}
}

var (
	errRCIUnavailable = errors.New("Локальный RCI KeeneticOS недоступен. Повторите проверку.")
	errRCIInvalid     = errors.New("Не удалось проверить ответ локального RCI KeeneticOS.")
	errHome           = errors.New("Не удалось подтвердить единственный частный мост Home с корректным адресом и маской IPv4.")
	errHomeOverlap    = errors.New("Подсеть Home пересекается с другим интерфейсом. Проверьте адреса и маски сегментов.")
	errHomeBridge     = errors.New("Не удалось подтвердить адрес и маску Home на одном локальном мосту Linux.")
	bridgeID          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
)

// Both endpoints are local, read-only and use the guard's proxy-free transport.
func (d routerDiscovery) rci(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:79/rci/show/"+path, nil)
	if err != nil || ctx.Err() != nil {
		return nil, errRCIUnavailable
	}
	client := http.Client{Transport: d.transport, Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, errRCIUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode >= 500 {
		return nil, errRCIUnavailable
	}
	if res.StatusCode != http.StatusOK {
		return nil, errRCIInvalid
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, errRCIUnavailable
	}
	if int64(len(data)) > limit {
		return nil, errRCIInvalid
	}
	return data, nil
}

func numberedID(id, prefix string) bool {
	n, ok := strings.CutPrefix(id, prefix)
	v, err := strconv.ParseUint(n, 10, 32)
	return ok && err == nil && n == strconv.FormatUint(v, 10)
}

func (p routerProfile) host() string { return net.JoinHostPort(p.Address, "9443") }

// Both ends of the subnet must belong to the same RFC 1918 allocation.
// The panel needs a host address with room for at least one other device.
func (p routerProfile) network() (netip.Prefix, error) {
	ip, err := netip.ParseAddr(p.Address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || p.Prefix > 30 {
		return netip.Prefix{}, errHome
	}
	minBits := map[byte]int{10: 8, 172: 12, 192: 16}[ip.As4()[0]]
	if minBits == 0 || p.Prefix < minBits {
		return netip.Prefix{}, errHome
	}
	lan := netip.PrefixFrom(ip, p.Prefix).Masked()
	if ip == lan.Addr() || !lan.Contains(ip.Next()) {
		return netip.Prefix{}, errHome
	}
	return lan, nil
}

type routerInterface struct {
	key, id, level, global, gateway string
}

func ipv4MaskBits(text string) int {
	mask, err := netip.ParseAddr(text)
	if err != nil || !mask.Is4() {
		return 0
	}
	bits, _ := net.IPMask(mask.AsSlice()).Size()
	return bits
}

func readHome(data []byte) (routerProfile, []routerInterface, error) {
	var p routerProfile
	var home string
	var interfaces []routerInterface
	var otherNets []netip.Prefix
	ids := make(map[string]int)
	for _, item := range configFields(data) {
		fields := configFields(item.raw)
		if fields == nil {
			return routerProfile{}, nil, errHome
		}
		iface := routerInterface{key: item.name, id: fields["id"].text(), level: fields["security-level"].text(),
			global: string(fields["global"].raw), gateway: string(fields["defaultgw"].raw)}
		interfaces = append(interfaces, iface)
		address := fields["address"].text()
		kind := fields["type"].text()
		ids[iface.id]++
		name := fields["interface-name"].text()
		if !strings.EqualFold(name, "Home") {
			// Compare connected segments, not wide tunnel routes. A local
			// address assigned to any other interface is itself a conflict.
			if ip, err := netip.ParseAddr(address); err == nil && ip.Is4() && !ip.IsUnspecified() {
				bits := 32
				if kind == "Bridge" || strings.HasSuffix(kind, "Ethernet") {
					width := ipv4MaskBits(fields["mask"].text())
					if width > 0 {
						bits = width
					} else if kind == "Bridge" {
						return routerProfile{}, nil, errHome
					}
				}
				otherNets = append(otherNets, netip.PrefixFrom(ip, bits))
			}
			continue
		}
		if home != "" || name != "Home" || iface.key != iface.id || !numberedID(iface.id, "Bridge") ||
			kind != "Bridge" || iface.level != "private" || iface.global != "false" ||
			iface.gateway != "" && iface.gateway != "false" {
			return routerProfile{}, nil, errHome
		}
		for _, status := range []string{"link", "state"} {
			if v, ok := fields[status]; ok && v.text() != "up" {
				return routerProfile{}, nil, errHome
			}
		}
		p.Prefix = ipv4MaskBits(fields["mask"].text())
		p.Address = address
		home = iface.id
	}
	lan, err := p.network()
	if err != nil || home == "" || ids[home] != 1 {
		return routerProfile{}, nil, errHome
	}
	for _, other := range otherNets {
		if lan.Overlaps(other) {
			return routerProfile{}, nil, errHomeOverlap
		}
	}
	return p, interfaces, nil
}

func (d routerDiscovery) isBridge(name string) bool {
	if !bridgeID.MatchString(name) {
		return false
	}
	info, err := os.Stat(filepath.Join(d.sysNet, name, "bridge"))
	return err == nil && info.IsDir()
}

func (d routerDiscovery) linuxBridge(p routerProfile) (string, error) {
	data, err := d.run("", "/opt/sbin/ip", "-o", "-4", "addr", "show")
	if err != nil || len(data) > 256<<10 {
		return "", errHomeBridge
	}
	lan, err := p.network()
	if err != nil {
		return "", err
	}
	var bridge string
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		if !strings.HasPrefix(f[3], p.Address+"/") {
			// ip prints the local address first. A peer prefix is not a LAN.
			addr, _, _ := strings.Cut(f[3], "/")
			local, _ := netip.ParseAddr(addr)
			other, _ := netip.ParsePrefix(f[3])
			if lan.Contains(local) || other.Bits() > 0 && lan.Overlaps(other) &&
				(slices.Contains(f[4:], "brd") || d.isBridge(f[1])) {
				return "", errHomeOverlap
			}
			continue
		}
		scope := slices.Index(f, "scope")
		index, ok := strings.CutSuffix(f[0], ":")
		n, err := strconv.ParseUint(index, 10, 32)
		if bridge != "" || !ok || err != nil || n == 0 ||
			f[3] != p.Address+"/"+strconv.Itoa(p.Prefix) || scope < 4 || scope+1 >= len(f) ||
			f[scope+1] != "global" || slices.Contains(f[scope+2:], "scope") {
			return "", errHomeBridge
		}
		bridge = f[1]
	}
	if !d.isBridge(bridge) {
		return "", errHomeBridge
	}
	return bridge, nil
}

// The HTTPS listener only needs Home. Retain a small interface summary for
// full discovery so that it never has to request the interface list twice.
func (d routerDiscovery) home(ctx context.Context) (routerProfile, []routerInterface, error) {
	data, err := d.rci(ctx, "interface", 256<<10)
	if err != nil {
		return routerProfile{}, nil, err
	}
	p, interfaces, err := readHome(data)
	if err != nil {
		return routerProfile{}, nil, err
	}
	p.Bridge, err = d.linuxBridge(p)
	if err != nil {
		return routerProfile{}, nil, err
	}
	p.Arch = entwareArch(runtime.GOARCH)
	p.URL = "https://" + p.host()
	return p, interfaces, nil
}

var (
	errPolicyName    = errors.New("Не удалось однозначно прочитать имя политики из S05xkeen. Проверьте значение name_policy.")
	errPolicyBinding = errors.New("Нужна одна политика XKeen с уникальной меткой и отдельными таблицами IPv4 и IPv6.")
	errProxyMark     = errors.New("Метка политики совпадает с меткой UDP XKeen 0x111. Проверьте политики KeeneticOS.")
	errWANBinding    = errors.New("Не удалось подтвердить единственный явный канал провайдера в политике XKeen.")
	errWANDefault    = errors.New("Основной маршрут ведёт к другому провайдеру. Проверьте канал для прямых исключений.")
	initialSetting   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=('[^']*'|"([^"\\]|\\.)*"|[A-Za-z0-9_./:$-]*)([ \t]+#.*)?$`)
	policyLabel      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	providerID       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*([./][A-Za-z0-9][A-Za-z0-9_-]*)*$`)
)

// S05xkeen is a shell script. Never source it or expand a value. XKeen's
// default only applies if there is no name_policy assignment at all.
func xkeenScript(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	const limit = 1 << 20
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return "", errPolicyName
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errPolicyName
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return "", errPolicyName
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n"), nil
}

func xkeenPolicyName(path string) (string, error) {
	script, err := xkeenScript(path)
	if err != nil {
		return "", err
	}
	return literalSetting(script, "name_policy", policyVariable, "Xkeen")
}

type settingPattern struct {
	change, declaration, fragment *regexp.Regexp
}

// Disallow reassignment and commands that replace a setting, while
// accepting ordinary reads and XKeen's inject_var table_mark "$table_mark".
func settingVariable(key string) settingPattern {
	const command = `(^|[;|&(){}!]|\b(if|then|elif|else|while|until|do|command|builtin)\b)[ \t]*`
	const environment = `([A-Za-z_][A-Za-z0-9_]*=[^;|&]*[ \t]+)?`
	declaration := `((unset|read|local|typeset|declare)[ \t]+([^;|&]*[ \t]+)?|for[ \t]+)['"]?` + key + `['"]?([ \t;|&()<>]|$)`
	assignment := `(^|[^[:alnum:]_])` + key + `[ \t]*[+:?]?=`
	if key == "name_policy" {
		assignment = `(^|[ \t;|&()])name_policy\b|[^[:alnum:]_$]name_policy[ \t]*[+:?]?=`
	}
	return settingPattern{
		change:      regexp.MustCompile(assignment + "|" + command + environment + declaration),
		declaration: regexp.MustCompile(`\b` + declaration),
		fragment:    regexp.MustCompile(declaration),
	}
}

var (
	policyVariable = settingVariable("name_policy")
	tableIDVar     = settingVariable("table_id")
	tableMarkVar   = settingVariable("table_mark")
)

func proxySettings(path string) bool {
	script, err := xkeenScript(path)
	if err != nil {
		return false
	}
	id, e1 := literalSetting(script, "table_id", tableIDVar, "")
	mark, e2 := literalSetting(script, "table_mark", tableMarkVar, "")
	return e1 == nil && e2 == nil && id == "111" && mark == "0x111"
}

func simpleSetting(line string) bool {
	line = strings.ReplaceAll(line, "${PATH}", "$PATH")
	return initialSetting.MatchString(line) && !strings.Contains(line, "$(") &&
		!strings.Contains(line, "${") && !strings.Contains(line, "`")
}

// Only an assignment in the initial block of simple settings is authoritative.
// Keep scanning the rest for ambiguity, including a second assignment split
// across lines. Never treat data in a here-document as a setting.
func literalSetting(script, key string, variable settingPattern, fallback string) (string, error) {
	var name string
	assignment := key + "="
	initial := true
	for script != "" {
		var line string
		line, script, _ = strings.Cut(script, "\n")
		line = strings.TrimLeft(line, " \t")
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			initial = false
			var logical strings.Builder
			suffixes := 0
			afterComment := -1
			declaration := variable.declaration
			// A trailing backslash in a comment does not join the next
			// line. Check each physical line as well as the joined form.
			for {
				part, more := strings.CutSuffix(line, "\\")
				logical.WriteString(part)
				if strings.Contains(line, key) {
					if variable.change.MatchString(line) {
						return "", errPolicyName
					}
					// Only exempt complete assignments to longer identifiers
					// such as other_name_policy on a single physical line.
					token := strings.TrimLeft(part, " \t")
					start := logical.Len() - len(token)
					separate := start == 0 || logical.String()[start-1] == ' ' || logical.String()[start-1] == '\t'
					id, _, _ := strings.Cut(token, "=")
					if separate && id != key && strings.HasSuffix(id, key) && simpleSetting(strings.TrimRight(token, " \t")) {
						suffixes++
					}
				}
				if more && strings.Contains(part, "#") {
					if afterComment < 0 {
						afterComment = logical.Len()
					} else {
						// A second comment can hide even the word boundary
						// before a continued command. Do not assume it is quoted.
						declaration = variable.fragment
					}
				}
				if !more {
					break
				}
				line, script, _ = strings.Cut(script, "\n")
			}
			// A comment can hide the start of a split key. Any additional
			// assignment after joining is ambiguous, even inside a word.
			joined := logical.String()
			if strings.Contains(joined, key) && (variable.change.MatchString(joined) || strings.Count(joined, assignment) > suffixes) {
				return "", errPolicyName
			}
			// A comment can mask a command boundary. Scan once from the
			// first possible boundary, since later hashes may be quoted.
			if afterComment >= 0 {
				tail := joined[afterComment:]
				if strings.Contains(tail, key) && declaration.MatchString(tail) {
					return "", errPolicyName
				}
			}
			continue
		}
		line = strings.TrimRight(line, " \t")
		if !strings.Contains(line, key) || !variable.change.MatchString(line) {
			// A stock S05xkeen has this exact assignment before its UDP
			// settings. Treat it as opaque text, never execute it.
			initial = initial && (simpleSetting(line) || key != "name_policy" && line == `_uname_r="$(uname -r)"`)
			continue
		}
		value, ok := strings.CutPrefix(line, assignment)
		if !initial || !ok || name != "" {
			return "", errPolicyName
		}
		if i := strings.IndexByte(value, '#'); i > 0 && (value[i-1] == ' ' || value[i-1] == '\t') {
			value = strings.TrimRight(value[:i], " \t")
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		if !policyLabel.MatchString(value) {
			return "", errPolicyName
		}
		name = value
	}
	if name == "" {
		return fallback, nil
	}
	return name, nil
}

func validPolicyTable(n uint32) bool {
	return n != 0 && n != 111 && n != 43111 && (n < 253 || n > 255)
}

func policyTable(f configField) uint32 {
	n, err := strconv.ParseUint(string(f.raw), 10, 32)
	// Do not select the system, XKeen TPROXY or our local fallback tables.
	if err != nil || !validPolicyTable(uint32(n)) {
		return 0
	}
	return uint32(n)
}

func (d routerDiscovery) policy(ctx context.Context, p *routerProfile) error {
	name, err := xkeenPolicyName(d.xkeen)
	if err != nil {
		return err
	}
	data, err := d.rci(ctx, "ip/policy", 64<<10)
	if err != nil {
		return err
	}
	return p.readPolicy(data, name)
}

func (p *routerProfile) readPolicy(data []byte, name string) error {
	var id, description, mark string
	var v4, v6 uint32
	marks := make(map[string]bool)
	tables4, tables6 := make(map[uint32]bool), make(map[uint32]bool)
	for _, item := range configFields(data) {
		fields := configFields(item.raw)
		m := guardMark(fields["mark"].text())
		if m == "111" {
			return errProxyMark
		}
		t4, t6 := policyTable(fields["table4"]), policyTable(fields["table6"])
		if !numberedID(item.name, "Policy") || m == "" || marks[m] || t4 == 0 || t6 == 0 || tables4[t4] || tables6[t6] {
			return errPolicyBinding
		}
		marks[m], tables4[t4], tables6[t6] = true, true, true
		if label := fields["description"].text(); strings.EqualFold(label, name) {
			if id != "" || !policyLabel.MatchString(label) {
				return errPolicyBinding
			}
			id, description, mark, v4, v6 = item.name, label, m, t4, t6
		}
	}
	if id == "" {
		return errPolicyBinding
	}
	p.Policy, p.PolicyName, p.Mark, p.Table4, p.Table6 = id, description, mark, v4, v6
	return nil
}

type policyPermission struct {
	index  int
	wan    string
	locked bool
}

// Remove only known terminal framing. The index lets boot protection compare
// the remaining running and startup settings without retaining raw config.
func policyLines(data string) []string {
	if len(data) > 1<<20 || strings.Contains(data, "Command::Base error[") || strings.Contains(data, "Network::PolicyTable error[") {
		return nil
	}
	data = strings.ReplaceAll(strings.ReplaceAll(data, "\x1b[K", ""), "\r\n", "\n")
	if strings.ContainsRune(data, '\r') {
		return nil
	}
	lines := strings.Split(strings.Trim(data, "\n"), "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], "! $$$ ") {
		lines = lines[1:]
	}
	if len(lines) < 4 || lines[len(lines)-1] != "!" {
		return nil
	}
	return lines
}

func findPolicyPermission(lines []string, policy, name string) (policyPermission, error) {
	var result policyPermission
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "ip") || !strings.EqualFold(fields[1], "policy") {
			continue
		}
		if len(fields) != 3 || !numberedID(fields[2], "Policy") || line != "ip policy "+fields[2] {
			return policyPermission{}, errWANBinding
		}
		if fields[2] != policy {
			continue
		}
		if result.wan != "" || i+3 >= len(lines) || lines[i+3] != "!" {
			return policyPermission{}, errWANBinding
		}
		description := strings.TrimLeft(lines[i+1], " \t")
		action := strings.TrimLeft(lines[i+2], " \t")
		label, ok := strings.CutPrefix(description, "description ")
		if description == lines[i+1] || action == lines[i+2] || !ok || !policyLabel.MatchString(label) || !strings.EqualFold(label, name) {
			return policyPermission{}, errWANBinding
		}
		action, locked := strings.CutPrefix(action, "no ")
		wan, ok := strings.CutPrefix(action, "permit global ")
		if !ok || len(wan) > 64 || !providerID.MatchString(wan) {
			return policyPermission{}, errWANBinding
		}
		result = policyPermission{index: i + 2, wan: wan, locked: locked}
	}
	if result.wan == "" {
		return policyPermission{}, errWANBinding
	}
	return result, nil
}

func provider(p routerProfile, interfaces []routerInterface, lines []string) (string, error) {
	perm, err := findPolicyPermission(lines, p.Policy, p.PolicyName)
	if err != nil {
		return "", err
	}
	matched := false
	for _, iface := range interfaces {
		public := iface.level == "public" && iface.global == "true"
		if public && iface.gateway != "" && iface.gateway != "true" && iface.gateway != "false" {
			return "", errWANBinding
		}
		if strings.EqualFold(iface.id, perm.wan) || strings.EqualFold(iface.key, perm.wan) {
			if matched || iface.id != perm.wan || iface.key != perm.wan || !public {
				return "", errWANBinding
			}
			matched = true
		}
		// Direct exceptions use the main route. A denied policy channel
		// may have no default route, but never accept a different active one.
		if iface.gateway == "true" && iface.id != perm.wan {
			return "", errWANDefault
		}
	}
	if !matched {
		return "", errWANBinding
	}
	return perm.wan, nil
}

// Keep typed errors for early boot and reuse the same running snapshot for
// provider verification and the saved-permission comparison.
func (d routerDiscovery) profile(ctx context.Context, wan bool) (routerProfile, []string, error) {
	p, interfaces, err := d.home(ctx)
	if err != nil {
		return routerProfile{Arch: entwareArch(runtime.GOARCH), Error: err.Error()}, nil, err
	}
	if err = d.policy(ctx, &p); err != nil {
		p.PolicyError = err.Error()
		return p, nil, err
	}
	if !wan {
		return p, nil, nil
	}
	data, err := d.run("", "/bin/ndmc", "-c", "show running-config")
	var lines []string
	if err == nil {
		lines = policyLines(data)
	}
	p.WAN, err = provider(p, interfaces, lines)
	if err != nil {
		p.WANError = err.Error()
	}
	return p, lines, err
}

func (d routerDiscovery) discover(ctx context.Context) (routerProfile, error) {
	p, _, err := d.profile(ctx, true)
	if p.Error == "" {
		err = nil
	}
	return p, err
}
