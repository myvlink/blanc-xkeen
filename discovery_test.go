package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const fixtureInterfaces = `{
 "Bridge2":{"id":"Bridge2","interface-name":"Guest","type":"Bridge","security-level":"private","global":false,"address":"192.168.80.1","mask":"255.255.255.0"},
 "PPPoE2":{"id":"PPPoE2","interface-name":"PPPoE2","type":"PPPoE","security-level":"public","global":true,"address":"203.0.113.2","description":"secret-label"},
 "Bridge3":{"id":"Bridge3","interface-name":"Home","type":"Bridge","security-level":"private","global":false,"address":"10.13.6.9","mask":"255.255.254.0","link":"up","state":"up"},
 "GigabitEthernet0/Vlan2":{"id":"GigabitEthernet0/Vlan2","interface-name":"ISP","type":"GigabitEthernet","security-level":"public","global":true,"defaultgw":true,"role":["inet"]}
}`
const fixtureAddresses = `1: lo    inet 127.0.0.1/8 scope host lo
3: br3    inet 192.168.80.1/24 brd 192.168.80.255 scope global br3
4: ppp2    inet 203.0.113.2/32 scope global ppp2
28: br5    inet 10.13.6.9/23 brd 10.13.7.255 scope global br5
`
const fixturePolicies = `{
 "Policy4":{"description":"secret-other-policy","mark":"1a2c","table4":4100,"table6":4100},
 "Policy7":{"description":"Xkeen","mark":"00001A2B","table4":4103,"table6":7103,"route4":{},"route6":{}}
}`
const fixtureRunning = `! $$$ Last change: time
system
    name secret-system
!
ip policy Policy7
    description XKEEN
    no permit global GigabitEthernet0/Vlan2
!
ip policy Policy4
    description secret-other-policy
    permit global PPPoE2
!
`

// Only the device boundary is simulated. The fixture has multiple addresses,
// multiple providers and a Linux bridge index that differs from the RCI ID.
type routerFixture struct {
	t                                        *testing.T
	d                                        routerDiscovery
	interfaces, addresses, policies, running string
	interfaceCode, policyCode                int
	fail                                     string
	reads                                    []string
}

func testRouter(t *testing.T) *routerFixture {
	t.Helper()
	f := &routerFixture{t: t, interfaces: fixtureInterfaces, addresses: fixtureAddresses, policies: fixturePolicies,
		running: fixtureRunning, interfaceCode: 200, policyCode: 200}
	dir := t.TempDir()
	f.d = routerDiscovery{transport: f, run: f.run, sysNet: filepath.Join(dir, "net"), xkeen: filepath.Join(dir, "S05xkeen")}
	for _, bridge := range []string{"br3", "br5"} {
		if err := os.MkdirAll(filepath.Join(f.d.sysNet, bridge, "bridge"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.script("#!/bin/sh\nname_policy=\"xkeen\"\nname_policy_full=\"xkeen_full\"\ntable_mark=\"0x111\"\n")
	return f
}

func (f *routerFixture) script(data string) {
	f.t.Helper()
	if err := os.WriteFile(f.d.xkeen, []byte(data), 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *routerFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	deadline, ok := r.Context().Deadline()
	if !ok || time.Until(deadline) > 3*time.Second || r.Method != "GET" || r.Body != nil {
		f.t.Fatalf("unexpected request %s %s", r.Method, r.URL)
	}
	var code int
	var data string
	switch r.URL.String() {
	case "http://127.0.0.1:79/rci/show/interface":
		f.reads = append(f.reads, "interface")
		code, data = f.interfaceCode, f.interfaces
	case "http://127.0.0.1:79/rci/show/ip/policy":
		f.reads = append(f.reads, "policy")
		code, data = f.policyCode, f.policies
	default:
		f.t.Fatalf("unexpected request %s", r.URL)
	}
	if code == 0 {
		return nil, errors.New("secret-rcI")
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Location": []string{"http://redirect.invalid/"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
}

func (f *routerFixture) run(stdin, name string, args ...string) (string, error) {
	if stdin != "" {
		f.t.Fatal("unexpected command input")
	}
	var command, data string
	switch {
	case name == "/opt/sbin/ip" && slices.Equal(args, []string{"-o", "-4", "addr", "show"}):
		command, data = "ip", f.addresses
	case name == "/bin/ndmc" && slices.Equal(args, []string{"-c", "show running-config"}):
		command, data = "ndmc", f.running
	default:
		f.t.Fatalf("unexpected command %s %s", name, args)
	}
	f.reads = append(f.reads, command)
	if f.fail == command {
		return data, errors.New("secret-command")
	}
	return data, nil
}

func (f *routerFixture) detect() routerProfile {
	f.t.Helper()
	p, err := f.d.discover(f.t.Context())
	if err != nil {
		f.t.Fatalf("expected usable Home, got %v", err)
	}
	raw, _ := json.Marshal(p)
	for _, s := range []string{"secret-", "203.0.113.2", "192.168.80.1", "permit global", "127.0.0.1", "name_policy="} {
		if strings.Contains(string(raw), s) {
			f.t.Fatalf("raw device data in profile %s", raw)
		}
	}
	return p
}

func TestDiscoverHomeAndExplicitProvider(t *testing.T) {
	f := testRouter(t)
	p := f.detect()
	if p.Address != "10.13.6.9" || p.Prefix != 23 || p.Bridge != "br5" || p.URL != "https://10.13.6.9:9443" {
		t.Fatalf("wrong LAN: %+v", p)
	}
	if p.Policy != "Policy7" || p.PolicyName != "Xkeen" || p.Mark != "1a2b" || p.Table4 != 4103 || p.Table6 != 7103 || p.WAN != "GigabitEthernet0/Vlan2" || p.PolicyError != "" || p.WANError != "" {
		t.Fatalf("wrong policy or WAN: %+v", p)
	}
	if !slices.Equal(f.reads, []string{"interface", "ip", "policy", "ndmc"}) {
		t.Fatal(f.reads)
	}
	if runtime.GOARCH == "arm64" && p.Arch != "aarch64-3.10" {
		t.Fatal("wrong ABI", p.Arch)
	}
}

func TestDiscoverRejectedLAN(t *testing.T) {
	for _, tc := range []struct{ name, find, replace string }{
		{"guest only", `"Home"`, `"Guests"`},
		{"multiple home names", `"Guest"`, `"Home"`},
		{"multiple home aliases", `"Guest"`, `"home"`},
		{"wrong type", `"Home","type":"Bridge"`, `"Home","type":"Ethernet"`},
		{"public home", `"Home","type":"Bridge","security-level":"private"`, `"Home","type":"Bridge","security-level":"public"`},
		{"global home", `"global":false,"address":"10`, `"global":true,"address":"10`},
		{"no global flag", `"global":false,"address":"10`, `"address":"10`},
		{"disabled home", `"state":"up"`, `"state":"down"`},
		{"duplicate address in RCI", "192.168.80.1", "10.13.6.9"},
		{"duplicate field", `"mask":"255.255.254.0"`, `"mask":null,"mask":"255.255.254.0"`},
		{"missing mask", `"mask":"255.255.254.0",`, ``},
		{"invalid mask", "255.255.254.0", "255.255.254.128"},
		{"mismatched id", `"id":"Bridge3"`, `"id":"Bridge8"`},
		{"ambiguous id", `"id":"Bridge2"`, `"id":"Bridge3"`},
		{"duplicate object", `"Bridge3":{`, `"Bridge3":{},"Bridge3":{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			f.interfaces = strings.Replace(f.interfaces, tc.find, tc.replace, 1)
			if f.interfaces == fixtureInterfaces {
				t.Fatal("invalid fixture")
			}
			f.rejectLAN()
		})
	}
}

func (f *routerFixture) rejectLAN() {
	f.t.Helper()
	p, err := f.d.discover(f.t.Context())
	if err == nil || strings.Contains(err.Error(), "secret-") || p.Address != "" || p.Bridge != "" || p.URL != "" || slices.Contains(f.reads, "ndmc") {
		f.t.Fatalf("unsafe LAN or leaked state: %+v, %v, %v", p, err, f.reads)
	}
}

func TestDiscoverPrivateSubnets(t *testing.T) {
	for _, tc := range []struct {
		address, mask, bits string
		valid               bool
	}{
		{"10.0.0.1", "255.0.0.0", "8", true},
		{"172.31.255.254", "255.240.0.0", "12", true},
		{"192.168.8.2", "255.255.255.252", "30", true},
		{"10.0.0.1", "254.0.0.0", "7", false},
		{"172.16.7.1", "255.224.0.0", "11", false},
		{"192.168.8.1", "255.254.0.0", "15", false},
		{"192.168.8.0", "255.255.255.0", "24", false},
		{"192.168.8.255", "255.255.255.0", "24", false},
		{"192.168.8.1", "255.255.255.254", "31", false},
		{"192.168.8.1", "255.255.255.255", "32", false},
		{"0.0.0.0", "0.0.0.0", "0", false},
		{"127.0.0.1", "255.0.0.0", "8", false},
		{"169.254.1.1", "255.255.0.0", "16", false},
		{"100.64.1.1", "255.255.0.0", "16", false},
		{"203.0.113.6", "255.255.255.0", "24", false},
		{"::ffff:10.13.6.9", "255.255.254.0", "23", false},
	} {
		t.Run(tc.address+"/"+tc.bits, func(t *testing.T) {
			f := testRouter(t)
			f.interfaces = strings.NewReplacer("10.13.6.9", tc.address, "255.255.254.0", tc.mask).Replace(f.interfaces)
			f.addresses = strings.Replace(f.addresses, "10.13.6.9/23", tc.address+"/"+tc.bits, 1)
			if tc.valid {
				if p := f.detect(); p.Address != tc.address {
					t.Fatalf("address %+v", p)
				}
			} else {
				f.rejectLAN()
			}
		})
	}
}

func TestDiscoverRequiresMatchingLinuxBridge(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"no local address", "10.13.6.9", "10.13.6.10"},
		{"prefix mismatch", "10.13.6.9/23", "10.13.6.9/24"},
		{"duplicate local address", "192.168.80.1", "10.13.6.9"},
		{"duplicate bridge", "br3    inet 192.168.80.1/24", "br3    inet 10.13.6.9/23"},
		{"no sysfs bridge", "br5", "eth1"},
		{"unsafe bridge", "br5", "../net/br5"},
		{"match wildcard", "br5", "br+"},
		{"local scope", "scope global br5", "scope host br5"},
		{"conflicting scope", "scope global br5", "scope host scope global br5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			if tc.next == "br+" {
				if err := os.MkdirAll(filepath.Join(f.d.sysNet, tc.next, "bridge"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			f.addresses = strings.ReplaceAll(f.addresses, tc.old, tc.next)
			f.rejectLAN()
		})
	}
}

func TestDiscoverUnavailableLAN(t *testing.T) {
	for _, code := range []int{0, 302, 404, 500} {
		f := testRouter(t)
		f.interfaceCode = code
		f.rejectLAN()
	}
	f := testRouter(t)
	f.interfaces += strings.Repeat(" ", 512<<10)
	f.rejectLAN()
	f = testRouter(t)
	f.fail = "ip"
	f.rejectLAN()
	f = testRouter(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.d.discover(ctx); err == nil {
		t.Fatal("accepted cancelled discovery")
	}
}

func TestDiscoverLiteralPolicyAndProvider(t *testing.T) {
	for _, script := range []string{"name_policy='Office-VPN'\n", "name_policy=\"Office-VPN\" # ok\n", "name_policy=Office-VPN\n"} {
		f := testRouter(t)
		f.script("# name_policy=Ignored\nname_policy_full=other\n" + script + strings.Repeat("#\n", 100000))
		f.policies = strings.Replace(f.policies, "Xkeen", "Office-VPN", 1)
		f.running = strings.ReplaceAll(strings.NewReplacer("XKEEN", "office-vpn", "no permit global GigabitEthernet0/Vlan2", "permit global IPoE.3").Replace(f.running), "\n", "\r\n") + "\x1b[K"
		f.interfaces = strings.ReplaceAll(f.interfaces, "GigabitEthernet0/Vlan2", "IPoE.3")
		if p := f.detect(); p.PolicyName != "Office-VPN" || p.WAN != "IPoE.3" || p.WANError != "" {
			t.Fatal(p)
		}
	}
	for _, present := range []bool{true, false} {
		f := testRouter(t)
		if present {
			f.script("# name_policy=ignored\nname_policy_full=ignored\n")
		} else if err := os.Remove(f.d.xkeen); err != nil {
			t.Fatal(err)
		}
		if p := f.detect(); p.Policy != "Policy7" {
			t.Fatal(p)
		}
	}
}

func (f *routerFixture) rejectPolicy() {
	f.t.Helper()
	if p := f.detect(); p.PolicyError == "" || p.Policy != "" || p.PolicyName != "" || p.Mark != "" || p.Table4 != 0 || p.Table6 != 0 || p.WAN != "" || slices.Contains(f.reads, "ndmc") {
		f.t.Fatalf("unsafe policy: %+v %v", p, f.reads)
	}
}

func TestDiscoverRejectsAmbiguousOrExecutablePolicyNames(t *testing.T) {
	for _, script := range []string{"name_policy=\n", "name_policy=\"xkeen\n", "name_policy=\"sec ret\"\n", "name_policy=xkeen\nname_policy=xkeen\n", "name_policy=xkeen; echo secret-input", "name_policy=$OTHER", "name_policy = xkeen", "export name_policy=foo", "name_policy=" + strings.Repeat("z", 65), "name_policy=xkeen\n" + strings.Repeat("#", 1<<20)} {
		f := testRouter(t)
		f.script(script)
		f.rejectPolicy()
	}
	f := testRouter(t)
	sentinel := filepath.Join(filepath.Dir(f.d.xkeen), "mutated")
	f.script("name_policy=\"$(touch " + sentinel + "; echo xkeen)\"\n")
	f.rejectPolicy()
	if _, err := os.Lstat(sentinel); !os.IsNotExist(err) {
		t.Fatal("S05xkeen was evaluated")
	}
}

func TestDiscoverRequiresUniquePolicyMarkAndTables(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"missing", "Xkeen", "secret-unknown"},
		{"duplicate name", "secret-other-policy", "XKEEN"},
		{"duplicate key", `"Policy7":`, `"Policy7":{},"Policy7":`},
		{"malformed id", "Policy7", "Policy7;cmd"},
		{"noncanonical id", "Policy7", "Policy07"},
		{"missing mark", `"mark":"00001A2B",`, ""},
		{"duplicate mark", "1a2c", "1a2b"},
		{"zero mark", "00001A2B", "0"},
		{"unsafe mark", "00001A2B", "123 -j ACCEPT"},
		{"malformed mark", "00001A2B", "0x1a2b"},
		{"duplicate field", `"table4":4103`, `"table4":4103,"table4":4200`},
		{"duplicate table", "4103", "4100"},
		{"negative table", "4103", "-4096"},
		{"overflowing table", "4103", "4294967296"},
		{"missing table", `"table6":7103,`, ""},
		{"string table", "7103", `"7103"`},
		{"reserved table", "7103", "254"},
		{"local table", "7103", "43111"},
		{"zero table", "7103", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			f.policies = strings.Replace(f.policies, tc.old, tc.next, 1)
			f.rejectPolicy()
		})
	}
	for _, code := range []int{0, 302, 404, 503} {
		f := testRouter(t)
		f.policyCode = code
		f.rejectPolicy()
	}
	f := testRouter(t)
	f.policies += strings.Repeat(" ", 64<<10)
	f.rejectPolicy()
}

func (f *routerFixture) rejectWAN() {
	f.t.Helper()
	if p := f.detect(); p.PolicyError != "" || p.Policy != "Policy7" || p.WAN != "" || p.WANError == "" {
		f.t.Fatalf("unsafe provider or lost policy: %+v", p)
	}
}

func TestDiscoverRequiresOneExplicitWAN(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"wrong policy", "ip policy Policy7", "ip policy Policy3"},
		{"duplicate block", "ip policy Policy4", "ip policy Policy7"},
		{"duplicate quoted block", "ip policy Policy4", `ip policy "Policy7"`},
		{"wrong description", "XKEEN", "secret-other-policy"},
		{"auto", "no permit global GigabitEthernet0/Vlan2", "permit auto"},
		{"extra route", "description XKEEN", "description XKEEN\n    route default"},
		{"multiple WAN", "description XKEEN", "description XKEEN\n    permit global PPPoE2"},
		{"unlisted provider", "GigabitEthernet0/Vlan2", "PPPoE999"},
		{"trailing directive", "GigabitEthernet0/Vlan2", "GigabitEthernet0/Vlan2 priority 1"},
		{"partial output", "permit global PPPoE2\n!", "permit global PPPoE2"},
		{"cli error", "system", "Command::Base error[0]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			f.running = strings.Replace(f.running, tc.old, tc.next, 1)
			f.rejectWAN()
		})
	}
	for _, bad := range []string{"wan;save", "x../foo", "../wan", "WAN//2", "ISP/../WAN", "-wan", "ISP 2", "wan$(test)", "ISP+", "secret-" + strings.Repeat("x", 64)} {
		f := testRouter(t)
		f.interfaces = strings.ReplaceAll(f.interfaces, "GigabitEthernet0/Vlan2", bad)
		f.running = strings.ReplaceAll(f.running, "GigabitEthernet0/Vlan2", bad)
		f.rejectWAN()
	}
	f := testRouter(t)
	f.fail = "ndmc"
	f.rejectWAN()
}

func TestDiscoverWANMustMatchPublicInterfaceAndDefault(t *testing.T) {
	for _, tc := range []struct{ name, old, next string }{
		{"not global", `"global":true,"defaultgw"`, `"global":false,"defaultgw"`},
		{"not public", `"security-level":"public","global":true,"defaultgw"`, `"security-level":"private","global":true,"defaultgw"`},
		{"wrong id", `"id":"GigabitEthernet0/Vlan2"`, `"id":"GigabitEthernet0/Vlan3"`},
		{"duplicate id", `"id":"PPPoE2"`, `"id":"GigabitEthernet0/Vlan2"`},
		{"ambiguous default", `"address":"203.0.113.2"`, `"defaultgw":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			f.interfaces = strings.Replace(f.interfaces, tc.old, tc.next, 1)
			f.rejectWAN()
		})
	}
	f := testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, `"defaultgw":true,`, "", 1)
	if p := f.detect(); p.WAN != "GigabitEthernet0/Vlan2" || p.WANError != "" {
		t.Fatal("denied provider without default", p)
	}
	f.interfaces = strings.Replace(f.interfaces, `"address":"203.0.113.2"`, `"defaultgw":true`, 1)
	f.rejectWAN()
}

func TestDiscoverRejectsConflictingInterfaceMetadata(t *testing.T) {
	f := testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, `"state":"up"`, `"state":"up","defaultgw":true`, 1)
	f.rejectLAN()
	for _, next := range []string{`"defaultgw":"true"`, `"defaultgw":1`} {
		f := testRouter(t)
		f.interfaces = strings.Replace(f.interfaces, `"defaultgw":true`, next, 1)
		f.rejectWAN()
	}
	f = testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, `"address":"203.0.113.2"`, `"defaultgw":true`, 1)
	if p := f.detect(); !strings.Contains(p.WANError, "прямых исключений") || p.WAN != "" {
		t.Fatal(p)
	}
	f = testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, `"id":"PPPoE2"`, `"id":"gigabitethernet0/vlan2"`, 1)
	f.rejectWAN()
}

func TestDiscoverAcceptsUnrelatedPortAliases(t *testing.T) {
	f := testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, "{", `{"1":{"id":"GigabitEthernet0/1","interface-name":"1","type":"Port"},`, 1)
	if p := f.detect(); p.Bridge != "br5" || p.WAN != "GigabitEthernet0/Vlan2" {
		t.Fatal(p)
	}
}

func TestDiscoverRejectsIndirectOrMalformedAssignments(t *testing.T) {
	for _, line := range []string{`eval "name_policy=other"`, "test x &&name_policy=xkeen", "(name_policy=unknown)", "true||name_policy=unknown", "name_policy=\x00xkeen", "name_policy=other\nname_policy=xkeen"} {
		f := testRouter(t)
		f.script(line + "\n")
		f.rejectPolicy()
	}
}

func TestDiscoverRejectsNoncanonicalDuplicateBlocks(t *testing.T) {
	for _, bad := range []string{"IP POLICY Policy7", "ip Policy Policy7", "ip policy Policy07"} {
		f := testRouter(t)
		f.running = strings.Replace(f.running, "ip policy Policy4", bad, 1)
		f.rejectWAN()
	}
	f := testRouter(t)
	f.running = strings.Replace(f.running, "description XKEEN", "description XKEEN", 1)
	f.rejectWAN()
}

func TestPolicyPermissionKeepsExactActionIndex(t *testing.T) {
	for _, tc := range []struct {
		action string
		denied bool
	}{
		{"permit global PPPoE8", false}, {"no permit global PPPoE8", true},
	} {
		lines := policyLines(strings.Replace(fixtureRunning, "no permit global GigabitEthernet0/Vlan2", tc.action, 1))
		perm, err := findPolicyPermission(lines, "Policy7", "Xkeen")
		if err != nil || perm.wan != "PPPoE8" || perm.locked != tc.denied || lines[perm.index] != "    "+tc.action {
			t.Fatal(perm, err)
		}
	}
}

func TestDiscoverDoesNotUseRCIOutageFallbackForBadData(t *testing.T) {
	for _, tc := range []struct {
		code   int
		outage bool
	}{{0, true}, {503, true}, {404, false}, {302, false}, {200, false}} {
		f := testRouter(t)
		f.interfaceCode = tc.code
		f.interfaces = `{"secret-field":0}`
		_, err := f.d.discover(t.Context())
		if err == nil || errors.Is(err, errRCIUnavailable) != tc.outage {
			t.Fatal(tc, err)
		}
	}
}

func TestDetectEntwareTargets(t *testing.T) {
	for arch, want := range map[string]string{"arm64": "aarch64-3.10", "mips": "mips-3.4", "mipsle": "mipsel-3.4"} {
		if got := entwareArch(arch); got != want {
			t.Fatal(arch, got)
		}
	}
}

func TestDiscoverRejectsOverlappingSegments(t *testing.T) {
	// Home is 10.13.6.9/23. Its source filter alone would also accept a
	// guest at 10.13.7.10 whenever a second segment uses 10.13.7.0/24.
	for _, tc := range []struct {
		name, address, mask, bits string
		rci, linux                bool
	}{
		{"guest in both sources", "10.13.7.1", "255.255.255.0", "24", true, true},
		{"guest in RCI only", "10.13.7.1", "255.255.255.0", "24", true, false},
		{"guest in Linux only", "10.13.7.1", "255.255.255.0", "24", false, true},
		{"larger guest in RCI", "10.13.4.1", "255.255.252.0", "22", true, false},
		{"larger guest in Linux", "10.13.4.1", "255.255.252.0", "22", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			if tc.rci {
				f.interfaces = strings.NewReplacer("192.168.80.1", tc.address, "255.255.255.0", tc.mask).Replace(f.interfaces)
			}
			if tc.linux {
				f.addresses = strings.Replace(f.addresses, "192.168.80.1/24 brd 192.168.80.255", tc.address+"/"+tc.bits, 1)
			}
			f.rejectLAN()
		})
	}
}

func TestDiscoverOverlappingProviderAddress(t *testing.T) {
	f := testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, "203.0.113.2", "10.13.6.20", 1)
	f.rejectLAN()
	f = testRouter(t)
	f.addresses += "39: vlan27 inet 10.13.4.6/22 brd 10.13.7.255 scope global vlan27\n"
	f.rejectLAN()
}

func TestDiscoverIgnoresUnrelatedTunnelRoutesAndAdjacentSegments(t *testing.T) {
	f := testRouter(t)
	f.interfaces = strings.Replace(f.interfaces, "{", `{"Tunnel1":{"id":"Tunnel1","type":"Wireguard","address":"10.60.2.1","mask":"255.0.0.0"},`, 1)
	f.interfaces = strings.Replace(f.interfaces, "192.168.80.1", "10.13.8.1", 1)
	f.addresses = strings.NewReplacer("192.168.80.1", "10.13.8.1", "192.168.80.255", "10.13.8.255").Replace(f.addresses)
	f.addresses += "39: tun1 inet 10.60.2.1/8 scope global tun1\n40: ppp3 inet 10.61.2.1 peer 10.13.6.1/32 scope global ppp3\n"
	if p := f.detect(); p.Bridge != "br5" || p.WANError != "" {
		t.Fatal(p)
	}
}

func TestDiscoverRejectsAmbiguousPolicyContexts(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"continued name", "name_poli\\\ncy=Office\n"},
		{"multiple continuations", "n\\\name_po\\\nli\\\ncy=Office\n"},
		{"continued overwrite", "name_policy=Xkeen\nname_poli\\\ncy=Office\n"},
		{"after continued inline comment", "mode=auto # note\\\nname_policy=Office\n"},
		{"overwrite after continued inline comment", "name_policy=Xkeen\nmode=auto # note\\\nname_policy=Office\n"},
		{"overwrite in middle of continued lines", "name_policy=Xkeen\nmode=auto # note\\\nname_policy=Office # note\\\nother=1\n"},
		{"split overwrite after inline comment", "name_policy=Xkeen\nmode=auto # note\\\nname_poli\\\ncy=Office\n"},
		{"continued value", "name_policy=Off\\\nice\n"},
		{"assignment as command argument", "echo hello \\\nname_policy=Office\n"},
		{"heredoc", "cat <<EOF\nname_policy=Office\nEOF\n"},
		{"quoted heredoc", "cat <<-'END'\n\tname_policy=Office\n\tEND\n"},
		{"multiline string", "value=\"first\nname_policy=Office\nlast\"\n"},
		{"conditional", "if false; then\n  name_policy=Office\nfi\n"},
		{"multiline expansion", "value=${other:-\nname_policy=Office\n}\n"},
		{"non-shell whitespace", "\u00a0name_policy=Office\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testRouter(t)
			// Both names exist. An accidental fallback would look valid in RCI.
			f.policies = strings.Replace(f.policies, "secret-other-policy", "Office", 1)
			f.running = strings.NewReplacer("secret-other-policy", "Office", "permit global PPPoE2", "permit global GigabitEthernet0/Vlan2").Replace(f.running)
			f.script(tc.script)
			f.rejectPolicy()
		})
	}
}

func TestDiscoverLiteralPolicyBeforeUnrelatedHereDocuments(t *testing.T) {
	f := testRouter(t)
	f.script(`#!/bin/sh
# Variables
PATH=/opt/bin:/opt/sbin:$PATH
green='\033[0;32m'
reset="\033[0m"

name_client="client"
name_app=app
name_policy="Office"
name_policy_full="Other"
printf '%s\n' \
  "$name_policy"
cat <<'END'
unrelated text
END
`)
	f.policies = strings.Replace(f.policies, "Xkeen", "Office", 1)
	f.running = strings.Replace(f.running, "XKEEN", "Office", 1)
	if p := f.detect(); p.PolicyName != "Office" || p.WAN != "GigabitEthernet0/Vlan2" {
		t.Fatal(p)
	}
}

func TestDiscoverRefusesTPROXYMarkConflict(t *testing.T) {
	for _, mark := range []string{"00001A2B", "1a2c"} {
		f := testRouter(t)
		f.policies = strings.Replace(f.policies, mark, "00000111", 1)
		if p := f.detect(); p.PolicyError == "" || p.Mark != "" || p.Policy != "" || slices.Contains(f.reads, "ndmc") {
			t.Fatal("a policy mark conflicts with UDP TPROXY", p)
		}
	}
}
