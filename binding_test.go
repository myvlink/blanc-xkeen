package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The HTTP and process boundaries are simulated. Keep a real locked state
// directory and apply the submitted xtables inputs to independent snapshots.
type guardDevice struct {
	*routerFixture
	g                                                    *Guard
	filter, mangle, tested, route, rule                  [2]string
	bridge, policy, wan, mark, startup, failWrite        string
	table, earlier, primaryRule, primaryRoute, connected [2]string
	mainRoutes                                           [2]string
	writes                                               []string
	commands                                             []string
	before                                               func(command string)
}

func testGuardDevice(t *testing.T) *guardDevice {
	t.Helper()
	f := testRouter(t)
	f.running = strings.Replace(f.running, "no permit global", "permit global", 1)
	f.script("name_policy=xkeen\ntable_id=111\ntable_mark=0x111\n")
	d := &guardDevice{routerFixture: f, bridge: "br5", policy: "Policy7", table: [2]string{"4103", "7103"}, wan: "GigabitEthernet0/Vlan2", mark: "1a2b", startup: f.running}
	d.g = &Guard{dir: t.TempDir(), transport: f, run: d.run, sysNet: f.d.sysNet, xkeen: f.d.xkeen}
	d.mainRoutes = [2]string{
		"10.13.6.0/23 dev br5 proto kernel scope link src 10.13.6.9\n" +
			"192.0.2.11 dev ppp0 proto kernel scope link src 198.51.100.8\n" +
			"192.168.80.0/24 dev eth3 proto kernel scope link src 192.168.80.2\n",
		"fe80::/64 dev ra0 proto kernel metric 256 pref medium\n" +
			"2001:db8::9 dev ezcfg0 proto kernel metric 256 linkdown pref medium\n",
	}
	for i := range d.filter {
		d.filter[i] = guardBase + guardEstablished
		d.primaryRule[i] = "99: from all fwmark 0x111 lookup 111\n"
		d.primaryRoute[i] = "local default dev lo scope host\n"
		d.connected[i] = [2]string{"10.13.6.0/23 dev br5 scope link metric 1000\n", "fe80::/64 dev ra0 metric 256 pref medium\n"}[i]
		d.mangle[i] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
	}
	return d
}

func (d *guardDevice) run(stdin, name string, args ...string) (string, error) {
	d.t.Helper()
	cmd := name + " " + strings.Join(args, " ")
	d.commands = append(d.commands, cmd)
	if d.before != nil {
		d.before(cmd)
	}
	write := func() error {
		d.writes = append(d.writes, cmd)
		if d.failWrite == cmd {
			return errors.New("secret-failure")
		}
		return nil
	}
	switch cmd {
	case "/opt/sbin/ip -o -4 addr show", "/bin/ndmc -c show running-config":
		return d.routerFixture.run(stdin, name, args...)
	case "/bin/ndmc -c more startup-config":
		if d.fail == "startup" {
			return "", errors.New("secret-read-error")
		}
		return d.startup, nil
	case "/bin/ndmc -c ip policy " + d.policy + " no permit global " + d.wan:
		if err := write(); err != nil {
			return "", err
		}
		d.running = strings.Replace(d.running, "    permit global "+d.wan, "    no permit global "+d.wan, 1)
		return "ok", nil
	case "/bin/ndmc -c ip policy " + d.policy + " permit global " + d.wan:
		if err := write(); err != nil {
			return "", err
		}
		d.running = strings.Replace(d.running, "    no permit global "+d.wan, "    permit global "+d.wan, 1)
		return "ok", nil
	case "/bin/ndmc -c copy running-config startup-config":
		if err := write(); err != nil {
			return "", err
		}
		d.startup = d.running
		return "ok", nil
	}
	if name == "/opt/sbin/ip" && len(args) >= 3 {
		i := slices.Index([]string{"-4", "-6"}, args[0])
		if i < 0 {
			d.t.Fatalf("unexpected family: %v", args)
		}
		table := d.table[i]
		switch strings.Join(args[1:], " ") {
		case "rule show":
			return "0: from all lookup local\n" + d.earlier[i] + d.primaryRule[i] + "100: from all fwmark 0x" + d.mark + " lookup " + table + "\n101: from all fwmark 0x" + d.mark + " blackhole\n" + d.rule[i], nil
		case "route show table " + table:
			if strings.Contains(d.running, "no permit global "+d.wan) {
				return d.connected[i], nil
			}
			return "default dev ppp2\n" + d.connected[i], nil
		case "route show table main":
			if d.fail == "main" {
				return "", errors.New("secret-main")
			}
			return d.mainRoutes[i], nil
		case "route show table 43111":
			return d.route[i], nil
		case "route show table 111":
			return d.primaryRoute[i], nil
		case "route add local default dev lo table 43111 proto 199":
			if err := write(); err != nil {
				return "", err
			}
			d.route[i] = []string{"local default dev lo proto 199 scope host", "local default dev lo proto 199 metric 1024 pref medium"}[i]
			return "", nil
		case "rule add pref 110 iif " + d.bridge + " fwmark 0x111 lookup 43111":
			if err := write(); err != nil {
				return "", err
			}
			d.rule[i] = "110: from all fwmark 0x111 iif " + d.bridge + " lookup 43111\n"
			return "", nil
		case "rule del pref 110 iif " + d.bridge + " fwmark 0x111 lookup 43111":
			if err := write(); err != nil {
				return "", err
			}
			d.rule[i] = strings.Replace(d.rule[i], "110: from all fwmark 0x111 iif "+d.bridge+" lookup 43111\n", "", 1)
			return "", nil
		case "route del local default dev lo table 43111 proto 199":
			if err := write(); err != nil {
				return "", err
			}
			d.route[i] = ""
			return "", nil
		}
	}
	if name == "/opt/sbin/ipset" && len(args) == 6 && args[0] == "create" && args[5] == "-exist" {
		return "", write()
	}
	for i, bin := range []string{"/opt/sbin/iptables", "/opt/sbin/ip6tables"} {
		switch cmd {
		case bin + " -w -t filter -S":
			return d.filter[i], nil
		case bin + " -w -t mangle -S":
			return d.mangle[i], nil
		case bin + "-restore --test --noflush":
			d.tested[i] = stdin
			return "", nil
		case bin + "-restore --noflush":
			if stdin == "" || d.tested[i] != stdin || !strings.HasSuffix(stdin, "\nCOMMIT\n") {
				d.t.Fatalf("unsafe commit: %q", stdin)
			}
			if err := write(); err != nil {
				return "", err
			}
			if strings.HasPrefix(stdin, "*filter\n") {
				if strings.Contains(stdin, "-X BLANC_GUARD") {
					d.filter[i] = guardBase + guardEstablished
				} else {
					d.filter[i] = guardHeader
					var body string
					for line := range strings.SplitSeq(stdin, "\n") {
						if tail, ok := strings.CutPrefix(line, "-I FORWARD 1 "); ok {
							d.filter[i] += "-A FORWARD " + tail + "\n" + guardEstablished
						} else if strings.HasPrefix(line, "-A BLANC_GUARD ") {
							body += line + "\n"
						}
					}
					d.filter[i] += body
				}
			} else if strings.HasPrefix(stdin, "*mangle\n") {
				for line := range strings.SplitSeq(stdin, "\n") {
					if tail, ok := strings.CutPrefix(line, "-D "); ok {
						d.mangle[i] = strings.Replace(d.mangle[i], "-A "+tail+"\n", "", 1)
					} else if strings.HasPrefix(line, "-A ") {
						d.mangle[i] += line + "\n"
					}
				}
			} else {
				d.t.Fatalf("wrong script %q", stdin)
			}
			return "", nil
		}
	}
	d.t.Fatalf("unexpected command %q", cmd)
	return "", errors.New("unexpected command")
}

func (d *guardDevice) cli(action string, want int) string {
	d.t.Helper()
	var out, stderr bytes.Buffer
	if code := d.g.command([]string{action}, &out, &stderr); code != want || strings.Contains(out.String()+stderr.String(), "secret-") {
		d.t.Fatalf("%s: code %d (want %d), output %q, error %q", action, code, want, out.String(), stderr.String())
	}
	return out.String()
}

func (d *guardDevice) marker(file string) string {
	d.t.Helper()
	raw, err := os.ReadFile(filepath.Join(d.g.dir, file))
	if err != nil {
		d.t.Fatal(err)
	}
	return string(raw)
}

func (d *guardDevice) noWrites() {
	d.t.Helper()
	if len(d.writes) != 0 {
		d.t.Fatalf("unexpected mutations: %q", d.writes)
	}
}

func TestGuardUsesVerifiedHomeAndPolicy(t *testing.T) {
	d := testGuardDevice(t)
	d.fail = "ndmc" // A simple provider is not required for filter protection.
	d.cli("on", 0)
	for i, body := range []string{guardV4, guardV6} {
		want := strings.NewReplacer("br0", "br5", "ffffaaa", "1a2b").Replace(guardHeader + guardJump + guardEstablished + body)
		if d.filter[i] != want {
			t.Fatalf("wrong bridge or policy: %s", d.filter[i])
		}
	}
	intent := d.marker("guard.enabled")
	for _, field := range []string{"br5", "Policy7", "Xkeen", "1a2b", "4103", "7103", "10.13.6.9"} {
		if !strings.Contains(intent, field) {
			t.Fatalf("missing proof for %q in %q", field, intent)
		}
	}
	if strings.Contains(intent, "secret-") || strings.Contains(intent, "GigabitEthernet") {
		t.Fatal("unscoped state", intent)
	}
	d.writes = nil
	d.cli("ensure", 0)
	if !strings.Contains(d.cli("status", 0), `"active":true`) {
		t.Fatal("not active")
	}
	d.noWrites()
	d.interfaceCode = 0
	d.cli("off", 0)
	for _, script := range d.tested {
		if !strings.Contains(script, "-D FORWARD -i br5 -m connmark --mark 0x1a2b -j BLANC_GUARD\n") {
			t.Fatal(script)
		}
	}
}

func TestGuardRejectsTransferredOrAmbiguousState(t *testing.T) {
	for _, scenario := range []string{"policy", "table4", "table6", "name", "bridge", "new host", "overlap", "missing Home", "invalid RCI", "foreign jump", "foreign output"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			intent := d.marker("guard.enabled")
			d.writes = nil
			switch scenario {
			case "policy":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy8", 1)
			case "table4":
				d.policies = strings.Replace(d.policies, "4103", "4900", 1)
			case "table6":
				d.policies = strings.Replace(d.policies, "7103", "7900", 1)
			case "name":
				d.script("name_policy=Office\n")
				d.policies = strings.Replace(d.policies, "Xkeen", "Office", 1)
			case "bridge":
				if err := os.MkdirAll(filepath.Join(d.d.sysNet, "lan.1", "bridge"), 0700); err != nil {
					t.Fatal(err)
				}
				d.addresses = strings.ReplaceAll(d.addresses, "br5", "lan.1")
			case "new host":
				d.interfaces = strings.ReplaceAll(d.interfaces, "10.13.6.9", "10.13.6.2")
				d.addresses = strings.ReplaceAll(d.addresses, "10.13.6.9", "10.13.6.2")
			case "overlap":
				d.addresses += "31: br4 inet 10.13.6.8/30 brd 10.13.6.11 scope global br4\n"
			case "missing Home":
				d.interfaces = strings.Replace(d.interfaces, "Home", "Away", 1)
			case "invalid RCI":
				d.policyCode = 403
			case "foreign jump":
				d.filter[1] = strings.Replace(d.filter[1], "-i br5", "-i br3", 1)
			case "foreign output":
				d.filter[1] = strings.Replace(d.filter[1], "-o br5", "-o br3", 1)
			}
			d.filter[0] = guardBase + guardEstablished
			d.cli("ensure", 1)
			if scenario != "new host" {
				d.cli("on", 1)
			}
			d.cli("status", 1)
			d.noWrites()
			if d.marker("guard.enabled") != intent {
				t.Fatal("retargeted state")
			}
		})
	}
}

func TestGuardBootFallbackBoundToSavedHome(t *testing.T) {
	for _, scenario := range []string{"lost interfaces", "lost policies", "moved host", "invalid script", "foreign live mark"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			intent := d.marker("guard.enabled")
			d.writes = nil
			d.filter[0] = guardBase + guardEstablished
			d.interfaceCode = 503
			switch scenario {
			case "lost policies":
				d.interfaceCode, d.policyCode = 200, 503
			case "moved host":
				d.addresses = strings.ReplaceAll(d.addresses, "10.13.6.9", "10.13.6.1")
			case "invalid script":
				d.script("name_policy=Another\n")
			case "foreign live mark":
				d.filter[1] = strings.Replace(d.filter[1], "0x1a2b", "0xabcd", 1)
			}
			d.cli("ensure", 1)
			if scenario == "lost interfaces" || scenario == "lost policies" {
				if !strings.Contains(d.filter[0], "-i br5 -m connmark --mark 0x1a2b") || slices.Contains(d.writes, "/opt/sbin/ip6tables-restore --noflush") {
					t.Fatal("unsafe recovery", d.filter, d.writes)
				}
			} else {
				d.noWrites()
			}
			if d.marker("guard.enabled") != intent {
				t.Fatal("saved offline guess")
			}
		})
	}
}

func TestGuardInvalidMarkerNeverRebinds(t *testing.T) {
	for _, raw := range []string{"corrupted\n", "a1\nextra", "aa", "fffAAAA\n", "ff \n", "0\n", "{}\n", "a; reboot\n"} {
		d := testGuardDevice(t)
		writeConfigFile(t, d.g.path(), raw)
		d.cli("ensure", 1)
		d.cli("on", 1)
		d.noWrites()
		if d.marker("guard.enabled") != raw {
			t.Fatal("claimed an invalid marker")
		}
	}
}

func TestGuardPreservesLegacyIdentity(t *testing.T) {
	d := testGuardDevice(t)
	writeConfigFile(t, d.g.path(), "1a2b\n")
	d.cli("ensure", 1)
	d.cli("on", 1)
	d.noWrites()
	if d.marker("guard.enabled") != "1a2b\n" {
		t.Fatal("transferred a legacy marker to another bridge")
	}
}

func TestGuardFailsClosedOnTPROXYMarkConflict(t *testing.T) {
	for _, m := range []string{"00001A2B", "1a2c"} {
		d := testGuardDevice(t)
		d.policies = strings.Replace(d.policies, m, "00000111", 1)
		d.cli("on", 1)
		d.noWrites()
	}
}

func TestBootDynamicPermissionLifecycle(t *testing.T) {
	for _, wan := range []string{"GigabitEthernet0/Vlan2", "Ethernet1.35"} {
		t.Run(wan, func(t *testing.T) {
			d := testGuardDevice(t)
			d.interfaces = strings.ReplaceAll(d.interfaces, d.wan, wan)
			d.running = strings.Replace(d.running, d.wan, wan, 1)
			d.startup, d.wan = d.running, wan
			before := d.running
			d.cli("on", 0)
			d.cli("boot-on", 0)
			if d.startup != strings.Replace(before, "    permit global "+wan, "    no permit global "+wan, 1) || d.startup != d.running {
				t.Fatal("permission edit out of scope")
			}
			for i, mangle := range d.mangle {
				if strings.Count(mangle, "-i br5 -m connmark --mark 0x1a2b") != 8 || strings.Count(mangle, "--ctstate NEW --ctdir ORIGINAL") != 4 || strings.Count(mangle, "-j PPE") != 4 || strings.Contains(mangle, "-j CONNMARK") {
					t.Fatal("wrong direct/PPE rules", mangle)
				}
				if !strings.Contains(d.rule[i], "fwmark 0x111 iif br5 lookup 43111") || !strings.Contains(d.route[i], "local default dev lo proto 199") {
					t.Fatal("wrong local fallback")
				}
			}
			d.reads, d.commands, d.writes = nil, nil, nil
			if !strings.Contains(d.cli("status", 0), `"bootActive":true`) {
				t.Fatal("boot status")
			}
			if !slices.Equal(d.reads, []string{"interface", "ip", "policy", "ndmc"}) || !slices.Contains(d.commands, "/opt/sbin/ip -4 route show table 4103") || !slices.Contains(d.commands, "/opt/sbin/ip -6 route show table 7103") {
				t.Fatal("wrong tables or repeated probes", d.reads, d.commands)
			}
			d.cli("ensure", 0)
			d.cli("boot-on", 0)
			d.noWrites()
			d.cli("off", 1)
			d.cli("boot-off", 0)
			if d.running != before || d.startup != before || d.rule != [2]string{} || d.route != [2]string{} || strings.Contains(strings.Join(d.mangle[:], ""), "BLANC_DIRECT") {
				t.Fatal("cleanup incomplete")
			}
			if _, err := os.Stat(d.g.bootPath()); !os.IsNotExist(err) {
				t.Fatal("orphaned boot marker")
			}
			if !strings.Contains(d.cli("status", 0), `"active":true`) {
				t.Fatal("lost base guard")
			}
		})
	}
}

func TestBootNeverAdoptsDifferentTarget(t *testing.T) {
	for _, scenario := range []string{"provider", "startup", "running", "policy", "table", "malformed boot", "malformed guard", "invalid RCI", "WAN unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			d.cli("boot-on", 0)
			switch scenario {
			case "provider":
				d.running = strings.Replace(d.running, d.wan, "Ethernet1.10", 1)
				d.startup = d.running
				d.interfaces = strings.ReplaceAll(d.interfaces, d.wan, "Ethernet1.10")
			case "startup":
				d.startup = strings.Replace(d.startup, d.wan, "PPPoE2", 1)
			case "running":
				d.running = strings.Replace(d.running, d.wan, "PPPoE2", 1)
			case "policy":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy2", 1)
			case "table":
				d.policies = strings.Replace(d.policies, "7103", "7102", 1)
			case "malformed boot":
				writeConfigFile(t, d.g.bootPath(), "Policy7 GigabitEthernet0/Vlan2\n")
			case "malformed guard":
				writeConfigFile(t, d.g.path(), "bad data\n")
			case "invalid RCI":
				d.interfaceCode = 403
			case "WAN unavailable":
				d.fail = "ndmc"
			}
			before := d.marker("boot.enabled")
			d.writes = nil
			d.cli("status", 1)
			d.cli("ensure", 1)
			d.cli("boot-on", 1)
			d.cli("boot-off", 1)
			d.cli("off", 1)
			d.noWrites()
			if d.marker("boot.enabled") != before {
				t.Fatal("lost boot proof")
			}
		})
	}
}

func TestBootRejectsUnsupportedSettingsBeforeMutation(t *testing.T) {
	for _, scenario := range []string{"mark", "table", "computed", "duplicate", "missing script", "lost WAN", "startup WAN", "dirty", "already locked", "v6 route", "v6 priority", "v6 foreign bridge", "v6 foreign rule", "v6 wrong policy mark"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			switch scenario {
			case "mark":
				d.script("name_policy=xkeen\ntable_id=111\ntable_mark=0x112\n")
			case "table":
				d.script("name_policy=xkeen\ntable_id=112\ntable_mark=0x111\n")
			case "computed":
				d.script("name_policy=xkeen\ntable_id=111\ntable_mark=$(echo 0x111)\n")
			case "duplicate":
				d.script("name_policy=xkeen\ntable_id=111\ntable_mark=0x111\ntable_mark=0x111\n")
			case "missing script":
				if err := os.Remove(d.d.xkeen); err != nil {
					t.Fatal(err)
				}
			case "lost WAN":
				d.fail = "ndmc"
			case "startup WAN":
				d.startup = strings.Replace(d.startup, d.wan, "PPPoE2", 1)
			case "dirty":
				d.running = strings.Replace(d.running, "secret-system", "custom", 1)
			case "already locked":
				d.running, d.startup = fixtureRunning, fixtureRunning
			case "v6 route":
				d.route[1] = "default dev ppp0"
			case "v6 priority":
				d.rule[1] = "110: from all lookup 9999"
			case "v6 foreign bridge":
				d.rule[1] = "110: from all fwmark 0x111 iif br3 lookup 43111"
			case "v6 foreign rule":
				d.mangle[1] += "-A PREROUTING -j ACCEPT -m comment --comment BLANC_DIRECT\n"
			case "v6 wrong policy mark":
				d.mark = "abcd"
			}
			d.writes = nil
			d.cli("boot-on", 1)
			d.noWrites()
			if _, err := os.Stat(d.g.bootPath()); !os.IsNotExist(err) {
				t.Fatal("claimed an unsupported binding")
			}
		})
	}
}

func TestGuardSnapshotConfirmation(t *testing.T) {
	for _, scenario := range []string{"new WAN", "late WAN", "snapshot home", "off changed policy", "boot WAN", "boot late WAN", "boot post-runtime", "boot external lock", "before save"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			boot := strings.HasPrefix(scenario, "boot ") || scenario == "before save"
			if boot || scenario == "off changed policy" {
				d.cli("on", 0)
			}
			d.writes, d.reads = nil, nil
			st, p := d.g.Snapshot()
			if st.Error != "" || p.WAN != "GigabitEthernet0/Vlan2" || p.Mark != "1a2b" || !slices.Equal(d.reads, []string{"interface", "ip", "policy", "ndmc"}) {
				t.Fatal("inconsistent snapshot", st, p, d.reads)
			}
			move := func() {
				d.interfaces = strings.ReplaceAll(d.interfaces, d.wan, "Ethernet8.22")
				d.running = strings.Replace(d.running, d.wan, "Ethernet8.22", 1)
				d.startup = strings.Replace(d.startup, d.wan, "Ethernet8.22", 1)
				d.before = nil
			}
			switch scenario {
			case "new WAN", "boot WAN":
				move()
			case "late WAN":
				d.before = func(cmd string) {
					if cmd == "/opt/sbin/ip6tables -w -t filter -S" {
						move()
					}
				}
			case "snapshot home":
				d.interfaces = strings.Replace(d.interfaces, "Home", "Away", 1)
			case "off changed policy":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy8", 1)
			case "boot late WAN":
				d.before = func(cmd string) {
					if strings.Contains(cmd, "-restore --test") {
						move()
					}
				}
			case "boot post-runtime":
				d.before = func(cmd string) {
					if strings.Contains(cmd, "-6 rule add ") {
						move()
					}
				}
			case "boot external lock":
				d.before = func(cmd string) {
					if strings.Contains(cmd, "-6 rule add ") {
						d.running, d.startup = fixtureRunning, fixtureRunning
						d.before = nil
					}
				}
			case "before save":
				d.before = func(cmd string) {
					if strings.Contains(d.running, "no permit global") && strings.Contains(cmd, "-6 route show table 7103") {
						move()
					}
				}
			}
			var err error
			if boot {
				err = d.g.SetBootFor(true, p)
			} else {
				err = d.g.SetFor(scenario != "off changed policy", p)
			}
			if err == nil {
				t.Fatal("accepted stale confirmation")
			}
			for _, cmd := range d.writes {
				if strings.Contains(cmd, "copy running-config") || strings.Contains(cmd, "ip policy") && scenario != "before save" {
					t.Fatal("persisted or redirected stale confirmation", cmd)
				}
			}
			if scenario != "boot post-runtime" && scenario != "before save" && scenario != "boot external lock" {
				d.noWrites()
			}
		})
	}
}

func TestGuardOfflineRefusesPartialEvidence(t *testing.T) {
	for _, scenario := range []string{"lost policy changed script", "lost home changed policy", "lost home invalid policy", "other boot marker", "conflicting filter"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			d.filter[0] = guardBase + guardEstablished
			d.interfaceCode = 503
			d.writes = nil
			switch scenario {
			case "lost policy changed script":
				d.interfaceCode, d.policyCode = 200, 503
				d.script("name_policy=Office\n")
			case "lost home changed policy":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy8", 1)
			case "lost home invalid policy":
				d.policyCode = 403
			case "other boot marker":
				writeConfigFile(t, d.g.bootPath(), "Policy0 PPPoE0\n")
			case "conflicting filter":
				d.filter[1] = strings.Replace(d.filter[1], "0x1a2b", "0x88b", 1)
			}
			d.cli("ensure", 1)
			d.noWrites()
		})
	}
}

func TestGuardDoesNotClaimDifferentOrphan(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	if err := os.Remove(d.g.path()); err != nil {
		t.Fatal(err)
	}
	d.policies = strings.Replace(d.policies, "00001A2B", "bb55", 1)
	d.writes = nil
	d.cli("status", 1)
	d.cli("on", 1)
	d.noWrites()
	if _, err := os.Stat(d.g.path()); !os.IsNotExist(err) {
		t.Fatal("orphan claimed")
	}
}

func TestGuardNewHomeAddressRequiresExplicitConfirmation(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	d.cli("boot-on", 0)
	d.interfaces = strings.ReplaceAll(d.interfaces, "10.13.6.9", "10.13.6.1")
	d.addresses = strings.ReplaceAll(d.addresses, "10.13.6.9", "10.13.6.1")
	d.writes = nil
	d.cli("ensure", 1)
	st, p := d.g.Snapshot()
	if st.Active || p.Address != "10.13.6.1" {
		t.Fatal("unexpected transfer", st, p)
	}
	d.noWrites()
	if err := d.g.SetFor(true, p); err != nil {
		t.Fatal(err)
	}
	d.cli("status", 0)
	d.noWrites()
	if !strings.Contains(d.marker("guard.enabled"), "10.13.6.1") {
		t.Fatal("old fallback address")
	}
}

func TestBootRotatesOnlyAfterVerifiedDirectCleanup(t *testing.T) {
	for _, action := range []string{"ensure", "boot-off"} {
		t.Run(action, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			d.cli("boot-on", 0)
			d.policies = strings.Replace(d.policies, "00001A2B", "acbe", 1)
			d.mark = "acbe"
			d.before = func(cmd string) {
				if cmd == "/opt/sbin/ip6tables -w -t mangle -S" && strings.Contains(d.filter[1], "0xacbe") {
					d.before = nil
					d.failWrite = "/opt/sbin/ip6tables-restore --noflush"
				}
			}
			d.cli(action, 1)
			if d.failWrite == "" {
				t.Fatal("cleanup did not run")
			}
			d.cli("status", 1)
			d.failWrite = ""
			if action == "boot-off" {
				if d.running != d.startup || !strings.Contains(d.running, "    permit global "+d.wan) {
					t.Fatal("expected confirmed open WAN before failed cleanup")
				}
				guard, boot := d.marker("guard.enabled"), d.marker("boot.enabled")
				mangle, route, rule := d.mangle, d.route, d.rule
				d.filter = [2]string{guardBase + guardEstablished, guardBase + guardEstablished}
				d.writes = nil
				d.cli("ensure", 1)
				for _, filter := range d.filter {
					if !strings.Contains(filter, "-i br5 -m connmark --mark 0xacbe -j BLANC_GUARD") {
						t.Fatal("failed boot-off left the new mark unprotected")
					}
				}
				if guard != d.marker("guard.enabled") || boot != d.marker("boot.enabled") || mangle != d.mangle || route != d.route || rule != d.rule {
					t.Fatal("ensure finalized an interrupted cleanup")
				}
				for _, cmd := range d.writes {
					if strings.HasPrefix(cmd, "/bin/ndmc ") {
						t.Fatal("changed permission while recovering", cmd)
					}
				}
			}
			d.cli(action, 0)
			d.cli("status", 0)
			for i := range d.filter {
				if !strings.Contains(d.filter[i], "0xacbe") || strings.Contains(d.mangle[i], "0x1a2b") {
					t.Fatal("incomplete migration", d.mangle[i])
				}
			}
		})
	}
}

func TestBootRefusesUnexpectedRouting(t *testing.T) {
	for _, scenario := range []string{"TPROXY hijack", "other policy lookup", "missing blackhole"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			d.cli("boot-on", 0)
			d.mangle[0] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
			switch scenario {
			case "TPROXY hijack":
				d.rule[0] += "165: from all fwmark 0x111 lookup 55555\n"
			case "other policy lookup":
				d.rule[1] += "166: from all fwmark 0x1a2b lookup 22222\n"
			case "missing blackhole":
				d.mark = "af"
			}
			d.writes = nil
			d.cli("ensure", 1)
			d.noWrites()
		})
	}
}

func TestBootRetriesAfterSaveFailure(t *testing.T) {
	for _, failure := range []string{"boot-on", "boot-off"} {
		t.Run(failure, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			if failure == "boot-off" {
				d.cli("boot-on", 0)
			}
			before := d.running
			d.failWrite = "/bin/ndmc -c copy running-config startup-config"
			d.cli(failure, 1)
			if d.running != before || d.startup != before {
				t.Fatal("permission not rolled back")
			}
			d.writes = nil
			d.cli("ensure", 1)
			d.cli("status", 1)
			d.noWrites()
			d.failWrite = ""
			d.cli(failure, 0)
			d.cli("status", 0)
		})
	}
}

func TestBootExternalPermissionChangeNeedsAttention(t *testing.T) {
	for _, scenario := range []string{"boot-off", "boot-on", "running only", "startup only"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			permit := d.running
			d.cli("boot-on", 0)
			if scenario != "running only" {
				d.startup = permit
			}
			if scenario != "startup only" {
				d.running = permit
			}
			d.writes = nil
			d.cli("status", 1)
			d.cli("ensure", 1)
			d.noWrites()
			if scenario == "running only" || scenario == "startup only" {
				d.cli("boot-on", 1)
				d.cli("boot-off", 1)
				d.noWrites()
				return
			}
			d.cli(scenario, 0)
			d.cli("status", 0)
			if scenario == "boot-off" {
				if d.startup != permit || d.running != permit {
					t.Fatal("permission edited on cleanup")
				}
				for _, cmd := range d.writes {
					if strings.HasPrefix(cmd, "/bin/ndmc") {
						t.Fatal("unexpected flash write", cmd)
					}
				}
				if _, err := os.Stat(d.g.bootPath()); !os.IsNotExist(err) {
					t.Fatal("lost emergency cleanup")
				}
			} else if d.startup != fixtureRunning || d.running != fixtureRunning {
				t.Fatal("not restored by explicit boot-on")
			}
		})
	}
}

func (d *guardDevice) checkOnlyFilterRecovery(want [2]string, restore bool) {
	t := d.t
	t.Helper()
	guard, boot := d.marker("guard.enabled"), d.marker("boot.enabled")
	mangle, rule, route := d.mangle, d.rule, d.route
	d.writes = nil
	d.cli("ensure", 1)
	if !restore {
		d.noWrites()
	} else if d.filter != want {
		t.Fatal("failed to restore both original filters", d.writes)
	}
	if st := d.g.Status(); st.Active != restore || st.BootActive || st.BootError == "" {
		t.Fatal("incorrect recovery status", st)
	}
	if guard != d.marker("guard.enabled") || boot != d.marker("boot.enabled") || mangle != d.mangle || rule != d.rule || route != d.route {
		t.Fatal("modified boot rules or saved intent")
	}
	for _, cmd := range d.writes {
		if !strings.HasPrefix(cmd, "/opt/sbin/ipset ") && !strings.HasSuffix(cmd, "tables-restore --noflush") {
			t.Fatal("unexpected boot change", cmd)
		}
	}
}

func TestGuardRestoresOnlyFilterOnBootFailure(t *testing.T) {
	for _, scenario := range []string{"permitted", "running only", "startup only", "startup unavailable", "different mark", "different startup", "damaged owner"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			permit := d.running
			d.cli("boot-on", 0)
			want := d.filter
			d.filter = [2]string{guardBase, guardBase}
			d.mangle[0] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
			d.rule[1], d.route[1] = "", ""
			d.running = permit
			restore := true
			switch scenario {
			case "permitted":
				d.startup = permit
			case "startup only":
				d.running, d.startup = d.startup, permit
			case "startup unavailable":
				d.running, d.fail = d.startup, "startup"
			case "different mark":
				d.policies = strings.Replace(d.policies, "00001A2B", "ba31", 1)
				restore = false
			case "different startup":
				d.startup = strings.Replace(d.startup, d.wan, "PPPoE2", 1)
				restore = false
			case "damaged owner":
				writeConfigFile(t, d.g.bootPath(), "broken\n")
				restore = false
			}
			d.checkOnlyFilterRecovery(want, restore)
		})
	}
}

func legacyUltraPair(t *testing.T, name string) (*guardDevice, string) {
	t.Helper()
	d := testGuardDevice(t)
	mapping := strings.NewReplacer("Policy7", "Policy0", "Xkeen", name, "4103", "4096", "7103", "4096", "br5", "br0", d.wan, "PPPoE0")
	d.policy, d.bridge, d.wan, d.table = "Policy0", "br0", "PPPoE0", [2]string{"4096", "4096"}
	d.interfaces, d.policies, d.addresses = mapping.Replace(d.interfaces), mapping.Replace(d.policies), mapping.Replace(d.addresses)
	d.running = mapping.Replace(d.running)
	d.connected[0], d.mainRoutes[0] = mapping.Replace(d.connected[0]), mapping.Replace(d.mainRoutes[0])
	d.startup = d.running
	d.mangle[1] = "-A PREROUTING -j _NDM_HOTSPOT_PRERT\n"
	d.script("#!/bin/sh\nname_policy=\"xkeen\"\n_uname_r=\"$(uname -r)\"\ntable_id=\"111\"\ntable_mark=\"0x111\"\ninject_var table_mark \"$table_mark\"\ninject_var table_id \"$table_id\"\necho \"$(( table_mark ))\"\n")
	if err := os.MkdirAll(filepath.Join(d.d.sysNet, "br0", "bridge"), 0700); err != nil {
		t.Fatal(err)
	}
	d.cli("on", 0)
	permit := d.running
	d.cli("boot-on", 0)
	writeConfigFile(t, d.g.path(), "1a2b\n")
	writeConfigFile(t, d.g.bootPath(), "Policy0 PPPoE0\n")
	d.writes = nil
	return d, permit
}

func TestBootLegacyUltraPair(t *testing.T) {
	for _, name := range []string{"Xkeen", "XKEEN", "xkeen"} {
		t.Run(name, func(t *testing.T) {
			d, _ := legacyUltraPair(t, name)
			if !strings.Contains(d.cli("status", 0), `"bootActive":true`) {
				t.Fatal("not active")
			}
			st, p := d.g.Snapshot()
			if !st.Active || !st.BootActive || p.PolicyName != name {
				t.Fatal("legacy pair", st, p)
			}
			if d.marker("guard.enabled") != "1a2b\n" || d.marker("boot.enabled") != "Policy0 PPPoE0\n" {
				t.Fatal("status changed legacy state")
			}
			d.cli("ensure", 0)
			d.noWrites()
			d.cli("boot-off", 0)
			d.cli("off", 0)
			d.cli("status", 0)
		})
	}
}

func TestBootLegacyFilterRecovery(t *testing.T) {
	for _, scenario := range []string{
		"permitted", "running only", "startup only", "startup unavailable",
		"RCI unavailable", "running unavailable", "other mark", "other bridge", "other provider",
		"other startup", "other owner", "mixed markers", "pending", "foreign filter", "WAN changed during check",
	} {
		t.Run(scenario, func(t *testing.T) {
			d, permit := legacyUltraPair(t, "XKEEN")
			want := d.filter
			d.filter = [2]string{guardBase, guardBase}
			d.mangle[0] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
			d.rule[1], d.route[1] = "", ""
			d.running = permit
			restore := false
			switch scenario {
			case "permitted":
				d.startup, restore = permit, true
			case "running only":
				restore = true
			case "startup only":
				d.running, d.startup, restore = d.startup, permit, true
			case "startup unavailable":
				d.running, d.fail, restore = d.startup, "startup", true
			case "RCI unavailable":
				d.interfaceCode = 503
			case "running unavailable":
				d.fail = "ndmc"
			case "other mark":
				d.policies = strings.Replace(d.policies, "00001A2B", "ba31", 1)
			case "other bridge":
				d.addresses = strings.ReplaceAll(d.addresses, "br0", "br5")
			case "other provider":
				d.running = strings.Replace(permit, d.wan, "PPPoE2", 1)
			case "other startup":
				d.startup = strings.Replace(d.startup, d.wan, "PPPoE2", 1)
			case "other owner", "mixed markers", "pending":
				owner := trialProfile.bootBinding()
				if scenario == "pending" {
					owner.Pending = "disable"
				} else if scenario == "other owner" {
					owner.WAN = "PPPoE2"
				}
				writeConfigFile(t, d.g.bootPath(), string(markerBytes(owner)))
			case "foreign filter":
				d.filter[1] = strings.Replace(want[1], "0x1a2b", "0x999", 1)
			case "WAN changed during check":
				d.before = func(cmd string) {
					if cmd == "/opt/sbin/ip6tables -w -t filter -S" {
						d.running = strings.Replace(permit, d.wan, "PPPoE2", 1)
						d.before = nil
					}
				}
			}
			d.checkOnlyFilterRecovery(want, restore)
		})
	}
}

func TestGuardRemovalStatusWithoutState(t *testing.T) {
	d := testGuardDevice(t)
	d.interfaceCode = 0
	d.cli("status", 0)
	if len(d.reads) > 0 {
		t.Fatal("clean status depended on RCI")
	}
	writeConfigFile(t, d.g.bootPath(), "Policy0 PPPoE0\n")
	d.cli("status", 1)
	d.cli("ensure", 1)
	d.cli("off", 1)
	d.noWrites()
}

func TestGuardCommandOutputBound(t *testing.T) {
	const key = "TEST_BLANC_OUTPUT_BOUND"
	if os.Getenv(key) == "child" {
		if _, err := os.Stdout.WriteString(strings.Repeat("a", 4<<20) + "x"); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(key, "child")
	if output, err := newGuard().run("", binary, "-test.run=^TestGuardCommandOutputBound$"); err == nil || len(output) != 0 {
		t.Fatalf("accepted or returned partial device output (%d bytes)", len(output))
	}
}

func TestGuardPendingBootDoesNotBypassConflictingEvidence(t *testing.T) {
	for _, scenario := range []string{"changed startup", "changed provider", "route conflict on rotation", "foreign mangle on rotation", "missing provider", "both RCI unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			d.cli("boot-on", 0)
			before := d.marker("guard.enabled")
			d.writes = nil
			d.filter[1] = guardBase + guardEstablished
			switch scenario {
			case "changed startup":
				d.startup = strings.Replace(d.startup, d.wan, "PPPoE2", 1)
			case "changed provider":
				d.running = strings.Replace(d.running, d.wan, "PPPoE2", 1)
			case "route conflict on rotation":
				d.policies = strings.Replace(d.policies, "00001A2B", "95ef", 1)
			case "foreign mangle on rotation":
				d.policies = strings.Replace(d.policies, "00001A2B", "95ef", 1)
				d.mark = "95ef"
				d.mangle[1] = strings.Replace(d.mangle[1], "-i br5", "-i br1", 1)
			case "missing provider":
				d.fail = "ndmc"
			case "both RCI unavailable":
				d.interfaceCode, d.policyCode = 503, 503
			}
			d.cli("ensure", 1)
			if scenario == "missing provider" || scenario == "both RCI unavailable" {
				if !strings.Contains(d.filter[1], "-i br5 -m connmark --mark 0x1a2b") {
					t.Fatal("lost known filter")
				}
				for _, cmd := range d.writes {
					if !strings.HasPrefix(cmd, "/opt/sbin/ipset ") && cmd != "/opt/sbin/ip6tables-restore --noflush" {
						t.Fatal("unexpected offline change", cmd)
					}
				}
			} else {
				d.noWrites()
			}
			if before != d.marker("guard.enabled") {
				t.Fatal("changed saved identity")
			}
		})
	}
}

func TestBootRefusesTableChangeBeforePermission(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	d.writes = nil
	d.before = func(cmd string) {
		if d.rule[1] != "" && cmd == "/bin/ndmc -c more startup-config" {
			d.script("name_policy=xkeen\ntable_id=112\ntable_mark=0x111\n")
			d.before = nil
		}
	}
	d.cli("boot-on", 1)
	for _, cmd := range d.writes {
		if strings.HasPrefix(cmd, "/bin/ndmc") {
			t.Fatal("wrote to unsupported binding", cmd)
		}
	}
}

func TestGuardDoesNotRemoveAmbiguousOrphans(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	if err := os.Remove(d.g.path()); err != nil {
		t.Fatal(err)
	}
	d.filter[0] = strings.Replace(d.filter[0], "0x1a2b", "0xab00", 1)
	d.writes = nil
	d.cli("off", 1)
	d.noWrites()
}

func TestGuardRestoresFilterDuringInterruptedBootChange(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	d.failWrite = "/opt/sbin/ip6tables-restore --noflush"
	before := d.running
	d.cli("boot-on", 1)
	d.failWrite = ""
	d.filter[0] = guardBase + guardEstablished
	d.writes = nil
	d.cli("ensure", 1)
	if !strings.Contains(d.filter[0], "-i br5 -m connmark --mark 0x1a2b") || d.running != before || d.startup != before {
		t.Fatal("lost primary guard or changed permission")
	}
	for _, cmd := range d.writes {
		if strings.HasPrefix(cmd, "/bin/ndmc") || strings.Contains(cmd, "ip6tables-restore") {
			t.Fatal("unconfirmed boot repair", cmd)
		}
	}
	d.cli("boot-on", 0)
	d.cli("status", 0)
}

func TestGuardDoesNotReuseOldMarkAfterConfirmedRotation(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	d.policies = strings.Replace(d.policies, "00001A2B", "aacc", 1)
	d.failWrite = "/opt/sbin/ip6tables-restore --noflush"
	d.cli("ensure", 1)
	d.failWrite = ""
	d.interfaceCode = 503
	d.filter[0] = guardBase + guardEstablished
	d.writes = nil
	d.cli("ensure", 1)
	d.noWrites()
	d.policyCode = 503
	d.filter[1] = guardBase + guardEstablished
	d.cli("ensure", 1)
	d.noWrites()
}

func TestBootUntrustedProxySettings(t *testing.T) {
	for _, change := range []string{
		"unset table_id", "read table_mark", "read -r other table_mark",
		"IFS= read -r table_mark", "IFS=' ' read table_id", "local table_id",
		"if true; then local table_mark; fi", "echo ok && unset table_id",
		`typeset "table_mark"`, "declare -i table_id", "command read -r table_mark",
		"table_\\\nmark=0x222", "if true; then table_id=222; fi", "table_mark=0x222",
	} {
		t.Run(change, func(t *testing.T) {
			d := testGuardDevice(t)
			d.script("name_policy=xkeen\ntable_id=111\ntable_mark=0x111\n" + change + "\n")
			d.cli("on", 0)
			d.writes = nil
			d.cli("boot-on", 1)
			d.noWrites()
		})
	}
}

func TestGuardRejectsOverwrittenXKeenSettings(t *testing.T) {
	for _, change := range []string{
		`read -r "name_policy" < settings.conf`, "unset 'name_policy'",
		"for table_id in 112; do :; done", "for table_mark in 0x112; do :; done",
	} {
		t.Run(change, func(t *testing.T) {
			d := testGuardDevice(t)
			d.script(xkeenSettings)
			d.cli("on", 0)
			d.cli("boot-on", 0)
			d.writes = nil
			d.script(strings.Replace(xkeenSettings, "inject_var table_id", change+"\ninject_var table_id", 1))
			d.cli("status", 1)
			d.cli("ensure", 1)
			d.cli("boot-on", 1)
			d.noWrites()
		})
	}
}

func TestBootRejectsMaskedOrDuplicateProxyRules(t *testing.T) {
	for _, rule := range []string{"103: from all fwmark 0x111/0xffffffff lookup 41100", "95: from all fwmark 0x0111 lookup 41100", "98: from all fwmark 0x111 lookup 111"} {
		d := testGuardDevice(t)
		d.rule[1] = rule + "\n"
		d.cli("on", 0)
		d.writes = nil
		d.cli("boot-on", 1)
		d.noWrites()
	}
}

func TestBootStatusRecognizesXKeenLocalRoute(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	d.cli("boot-on", 0)
	d.writes = nil
	d.script(`name_policy="xkeen"
table_id="111"
table_mark="0x111"
ip -"$ip_version" route add local default dev lo table "$table_id" >/dev/null 2>&1 || true
`)
	d.cli("status", 0)
	d.cli("ensure", 0)
	d.noWrites()
}

func TestBootRequiresHotspotBeforeDirect(t *testing.T) {
	for family, hook := range []string{"_NDM_HOTSPOT_PREROUTING_MANGL", "_NDM_HOTSPOT_PRERT"} {
		t.Run(hook, func(t *testing.T) {
			d := testGuardDevice(t)
			header := "-A PREROUTING -j " + hook + "\n"
			const other = "-A PREROUTING -i br2 -j ACCEPT\n"
			d.mangle[family] = header + other
			d.cli("on", 0)
			d.cli("boot-on", 0)
			healthy := d.mangle
			own := strings.TrimPrefix(healthy[family], header+other)
			misordered := own + header + other
			if family == 1 {
				first, rest, _ := strings.Cut(own, "\n")
				misordered = first + "\n" + header + other + rest
			}
			d.mangle[family] = misordered
			d.writes = nil
			d.cli("status", 1)
			d.noWrites()
			d.cli("ensure", 0)
			d.cli("status", 0)
			if d.mangle != healthy || !slices.Equal(d.writes, []string{guardFamilies[family].bin + "-restore --noflush"}) {
				t.Fatal("unexpected direct repair", d.writes)
			}
			d.mangle[family] = misordered
			d.cli("boot-off", 0)
			if d.mangle[family] != header+other {
				t.Fatal("removed unrelated rules")
			}
		})
	}
}

func TestBootOffAfterHotspotRemoval(t *testing.T) {
	for _, scenario := range []string{"empty", "own", "foreign"} {
		t.Run(scenario, func(t *testing.T) {
			d := testGuardDevice(t)
			d.cli("on", 0)
			permit := d.running
			d.cli("boot-on", 0)
			d.writes = nil
			for i, mangle := range d.mangle {
				_, d.mangle[i], _ = strings.Cut(mangle, "\n")
			}
			if scenario == "empty" {
				d.mangle = [2]string{}
			}
			if scenario == "foreign" {
				d.mangle[1] += "-A PREROUTING -m comment --comment BLANC_DIRECT -j ACCEPT\n"
			}
			d.cli("status", 1)
			d.cli("ensure", 1)
			d.cli("boot-on", 1)
			d.noWrites()
			d.running, d.startup = permit, permit
			if scenario == "foreign" {
				d.cli("boot-off", 1)
				d.noWrites()
				return
			}
			d.cli("boot-off", 0)
			if d.mangle != [2]string{} || d.running != permit || d.startup != permit {
				t.Fatal("incomplete recovery")
			}
			for _, cmd := range d.writes {
				if strings.HasPrefix(cmd, "/bin/ndmc ") {
					t.Fatal("unnecessary permission change", cmd)
				}
			}
			d.cli("off", 0)
		})
	}
}

func TestBootRejectsEarlierRoutes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family int
		rule   string
	}{
		{"policy masked", 0, "95: from all fwmark 0x1a00/0xff00 lookup 55555"},
		{"proxy masked", 1, "95: from all fwmark 0x100/0xf00 lookup 55555"},
		{"policy masked ignored bits", 1, "95: from all fwmark 0x1aff/0xff00 lookup 55555"},
		{"zero mask", 0, "95: from all fwmark 0x0/0x0 lookup 55555"},
		{"broad main", 0, "90: from all lookup main"},
		{"inverted", 1, "90: not from all fwmark 0x2 lookup main"},
		{"unknown iif", 0, "90: from all iif br5 lookup main"},
		{"unknown selector", 1, "90: from all uidrange 0-9999 lookup main"},
		{"mask parse error", 1, "95: from all fwmark 0x2/broken lookup main"},
	} {
		for _, stage := range []string{"boot-on", "status"} {
			t.Run(tc.name+"/"+stage, func(t *testing.T) {
				d := testGuardDevice(t)
				d.cli("on", 0)
				if stage == "status" {
					d.cli("boot-on", 0)
				}
				d.earlier[tc.family] = tc.rule + "\n"
				d.writes = nil
				d.cli(stage, 1)
				if stage == "status" {
					d.cli("ensure", 1)
				} else if _, err := os.Stat(d.g.bootPath()); !os.IsNotExist(err) {
					t.Fatal("claimed a conflicting route")
				}
				d.noWrites()
			})
		}
	}
}

func TestBootAcceptsIndependentPriorities(t *testing.T) {
	d := testGuardDevice(t)
	for i := range d.earlier {
		d.earlier[i] = "95: from all fwmark 0x8000/0xf000 lookup 55555\n"
		d.rule[i] = "102: from all fwmark 0x1a2c lookup 4098\n103: from all fwmark 0x1a2c blackhole\n"
	}
	d.primaryRule[0], d.primaryRoute[0] = "", ""
	d.primaryRoute[1] = "fe80::/64 dev ra0 metric 256 pref medium\nlocal default dev lo metric 1024 pref medium\n"
	d.cli("on", 0)
	d.cli("boot-on", 0)
	for i := range d.rule {
		d.rule[i] = "102: from all fwmark 0x1a2c lookup 4098\n103: from all fwmark 0x1a2c blackhole\n" + d.rule[i] + "32766: from all lookup main\n"
	}
	d.writes = nil
	d.cli("status", 0)
	d.cli("ensure", 0)
	d.noWrites()
}

func TestBootRequiresLocalPrimaryTPROXY(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family int
		route  string
	}{
		{"v4 default", 0, "default dev ppp0"},
		{"v6 default", 1, "default via 2001:db8::1 dev eth3"},
		{"specific prefix", 0, "192.0.2.0/24 dev ppp0\nlocal default dev lo scope host"},
		{"unsafe local default", 1, "local default dev lo via 2001:db8::1"},
		{"link local via", 1, "fe80::/64 via 2001:db8::1 dev eth3\nlocal default dev lo metric 1024 pref medium"},
	} {
		for _, stage := range []string{"boot-on", "status"} {
			t.Run(tc.name+"/"+stage, func(t *testing.T) {
				d := testGuardDevice(t)
				d.cli("on", 0)
				if stage == "status" {
					d.cli("boot-on", 0)
				}
				d.primaryRoute[tc.family] = tc.route + "\n"
				d.writes = nil
				d.cli(stage, 1)
				if stage == "status" {
					d.cli("ensure", 1)
				}
				d.noWrites()
			})
		}
	}
}

func TestBootProtectsGapBeforeFallback(t *testing.T) {
	for _, early := range []string{"105: from all lookup main", "105: not from all fwmark 0x2 lookup main", "105: from all fwmark 0x100/0xf00 lookup 12345"} {
		d := testGuardDevice(t)
		d.cli("on", 0)
		d.rule[1] = early + "\n"
		d.writes = nil
		d.cli("boot-on", 1)
		d.noWrites()
	}
}

func TestBootEmptyXKeenTableKeepsFallback(t *testing.T) {
	d := testGuardDevice(t)
	d.primaryRoute[0], d.primaryRoute[1] = "", "fe80::/64 dev ra0 metric 256 pref medium\n"
	d.cli("on", 0)
	d.cli("boot-on", 0)
	d.cli("status", 0)
	rule, route := d.rule, d.route
	d.cli("boot-off", 0)
	if d.rule != rule || d.route != route {
		t.Fatal("removed fallback before XKeen loopback route appeared")
	}
	d.cli("off", 0)
}

func TestBootRejectsUnprovenPolicyRoutes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		family      int
		route, main string
	}{
		{"split defaults", 0, "0.0.0.0/1 dev ppp2 scope link metric 1000\n128.0.0.0/1 dev ppp2 scope link metric 1000", ""},
		{"broad IPv6", 1, "2000::/3 dev ppp2 metric 256 pref medium", ""},
		{"split copy", 0, "128.0.0.0/1 dev ppp2 scope link metric 1000", "128.0.0.0/1 dev ppp2 proto kernel scope link src 198.51.100.2"},
		{"broad copy", 1, "2000::/3 dev ppp2 metric 256 pref medium", "2000::/3 dev ppp2 proto kernel metric 256 pref medium"},
		{"different interface", 0, "10.13.6.0/23 dev eth3 scope link metric 1000", ""},
		{"different prefix", 0, "10.13.6.0/24 dev br5 scope link metric 1000", ""},
		{"foreign source", 0, "198.18.0.0/19 dev eth3 scope link metric 1000", "198.18.0.0/19 dev eth3 proto kernel scope link src 198.51.100.5"},
		{"invalid peer source", 0, "192.0.2.33 dev ppp0 scope link metric 1000", "192.0.2.33 dev ppp0 proto kernel scope link src 0.0.0.0"},
		{"static route", 0, "203.0.113.0/24 dev ppp0 scope link metric 1000", "203.0.113.0/24 dev ppp0 proto static scope link src 203.0.113.1"},
		{"via", 1, "2001:db8::9 via fe80::1 dev ezcfg0 metric 256 pref medium", ""},
		{"nonlocal", 1, "2001:db8:1::/64 dev ra0 metric 256 pref medium", ""},
		{"throw", 0, "throw 10.13.6.0/23 dev br5 scope link metric 1000", ""},
		{"wrong family", 1, "10.13.6.0/23 dev br5 scope link metric 1000", ""},
		{"duplicate", 0, "10.13.6.0/23 dev br5 scope link metric 1000", ""},
	} {
		for _, action := range []string{"boot-on", "status"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				d := testGuardDevice(t)
				d.cli("on", 0)
				if action == "status" {
					d.cli("boot-on", 0)
				}
				d.connected[tc.family] += tc.route + "\n"
				d.mainRoutes[tc.family] += tc.main + "\n"
				d.writes = nil
				d.cli(action, 1)
				if action == "status" {
					d.cli("ensure", 1)
				} else if _, err := os.Stat(d.g.bootPath()); !os.IsNotExist(err) {
					t.Fatal("claimed unverified routes")
				}
				d.noWrites()
			})
		}
	}
}

func TestBootSkipsMainForEmptyPolicy(t *testing.T) {
	d := testGuardDevice(t)
	d.connected = [2]string{}
	d.fail = "main"
	d.cli("on", 0)
	d.cli("boot-on", 0)
	d.cli("status", 0)
	d.cli("ensure", 0)
	for _, cmd := range d.commands {
		if strings.HasSuffix(cmd, "route show table main") {
			t.Fatal("read main without connected routes")
		}
	}
}

func TestBootVerifiesConnectedRoutesOnce(t *testing.T) {
	d := testGuardDevice(t)
	d.connected[0] += "198.18.0.0/19 dev eth3 scope link metric 1000\n192.0.2.1 dev ppp0 scope link metric 1000\n"
	d.connected[1] += "2001:db8::1 dev ezcfg0 metric 256 linkdown pref medium\nfe80::/64 dev eth3 metric 256 pref medium\n"
	d.mainRoutes[0] += "198.18.0.0/19 dev eth3 proto kernel scope link src 198.18.9.20\n192.0.2.1 dev ppp0 proto kernel scope link src 198.51.100.8\n"
	d.mainRoutes[1] += "2001:db8::1 dev ezcfg0 proto kernel metric 256 linkdown pref medium\nfe80::/64 dev eth3 proto kernel metric 256 pref medium\n"
	for i := range d.primaryRoute {
		d.primaryRoute[i] += d.connected[i]
	}
	d.cli("on", 0)
	d.cli("boot-on", 0)
	d.commands, d.writes = nil, nil
	d.cli("status", 0)
	for i, family := range []string{"-4", "-6"} {
		for _, table := range []string{"main", d.table[i]} {
			if strings.Count(strings.Join(d.commands, "\n")+"\n", family+" route show table "+table+"\n") != 1 {
				t.Fatal("missing or repeated route snapshot", d.commands)
			}
		}
	}
	d.fail = "main"
	d.cli("status", 1)
	d.cli("ensure", 1)
	d.noWrites()
	d.fail = ""
	d.mangle[0] = "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
	d.cli("ensure", 0)
	d.cli("status", 0)
	d.cli("boot-off", 0)
	if d.route != [2]string{} || d.rule != [2]string{} {
		t.Fatal("failed to release fallback with verified connected routes")
	}
}

func TestBootAcceptsOnlyConnectedCopiesInPrimary(t *testing.T) {
	for _, tc := range []struct {
		name           string
		family         int
		copied, source string
		valid          bool
	}{
		{"home", 0, "10.13.6.0/23 dev br5 scope link metric 1000", "10.13.6.0/23 dev br5 scope link metric 1000", true},
		{"peer", 0, "192.0.2.11 dev ppp0 scope link metric 1000", "192.0.2.11   dev ppp0 scope link metric 1000", true},
		{"ethernet", 0, "192.168.80.0/24 dev eth3 scope link metric 1000", "192.168.80.0/24 dev eth3 scope link metric 1000", true},
		{"link down", 1, "fe80::/64 dev ra0 metric 256 linkdown pref medium", "fe80::/64 dev ra0 metric 256 linkdown pref medium", true},
		{"v6 host", 1, "2001:db8::9 dev ezcfg0 metric 256 linkdown pref medium", "2001:db8::9 dev ezcfg0 metric 256 linkdown pref medium", true},
		{"duplicate source", 0, "192.0.2.11 dev ppp0 scope link metric 1000", "192.0.2.11 dev ppp0 scope link metric 1000\n192.0.2.11 dev ppp0 scope link metric 1000", false},
		{"wrong family", 0, "2001:db8::1 dev ppp0 scope link metric 1000", "2001:db8::1 dev ppp0 scope link metric 1000", false},
		{"different interface", 0, "10.13.6.0/23 dev eth3 scope link metric 1000", "10.13.6.0/23 dev br5 scope link metric 1000", false},
		{"different ipv6 interface", 1, "fe80::/64 dev ra0 metric 256 pref medium", "fe80::/64 dev eth3 metric 256 pref medium", false},
		{"different prefix", 0, "10.13.6.0/22 dev br5 scope link metric 1000", "10.13.6.0/23 dev br5 scope link metric 1000", false},
		{"without scope", 0, "192.0.2.11 dev ppp0 metric 1000", "192.0.2.11 dev ppp0 metric 1000", false},
		{"via", 0, "192.0.2.11 via 192.0.2.1 dev ppp0 scope link metric 1000", "192.0.2.11 via 192.0.2.1 dev ppp0 scope link metric 1000", false},
		{"v4 any", 0, "0.0.0.0/0 dev ppp0 scope link metric 1000", "0.0.0.0/0 dev ppp0 scope link metric 1000", false},
		{"v6 any", 1, "::/0 dev eth3 metric 256 pref medium", "::/0 dev eth3 metric 256 pref medium", false},
		{"unexpected option", 0, "192.0.2.11 dev ppp0 scope link metric 1000 onlink", "192.0.2.11 dev ppp0 scope link metric 1000 onlink", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testGuardDevice(t)
			d.primaryRoute[tc.family] += tc.copied + "\n"
			d.connected[tc.family] = tc.source + "\n"
			d.cli("on", 0)
			d.writes = nil
			if !tc.valid {
				d.cli("boot-on", 1)
				d.noWrites()
				return
			}
			d.cli("boot-on", 0)
			d.cli("status", 0)
			d.writes = nil
			d.connected[tc.family] = ""
			d.cli("status", 1)
			d.cli("ensure", 1)
			d.noWrites()
		})
	}
}

func TestBootOffAfterManualWANRecovery(t *testing.T) {
	for _, priority := range []string{"90", "105"} {
		for _, scenario := range []string{"cleanup", "still locked", "foreign 110", "foreign 43111", "foreign direct", "other policy lookup", "other WAN", "foreign marker"} {
			t.Run(priority+"/"+scenario, func(t *testing.T) {
				d := testGuardDevice(t)
				d.cli("on", 0)
				permit := d.running
				d.cli("boot-on", 0)
				d.writes = nil
				early := priority + ": from all lookup main\n"
				if priority == "90" {
					d.earlier[0] = early
				} else {
					d.rule[1] = early + d.rule[1]
				}
				d.cli("status", 1)
				d.cli("ensure", 1)
				d.noWrites()
				if scenario != "still locked" {
					d.startup, d.running = permit, permit
				}
				switch scenario {
				case "foreign 110":
					d.rule[0] += "110: from all lookup 55111\n"
				case "foreign 43111":
					d.route[1] = "default dev ppp0"
				case "foreign direct":
					d.mangle[1] = strings.Replace(d.mangle[1], "-i br5", "-i br3", 1)
				case "other policy lookup":
					d.mark = "ffba"
				case "other WAN":
					d.interfaces = strings.ReplaceAll(d.interfaces, d.wan, "Ethernet1.50")
				case "foreign marker":
					writeConfigFile(t, d.g.bootPath(), "Policy0 PPPoE0\n")
				}
				d.cli("boot-on", 1)
				d.noWrites()
				if scenario != "cleanup" {
					before := d.marker("boot.enabled")
					d.cli("boot-off", 1)
					d.noWrites()
					if d.marker("boot.enabled") != before {
						t.Fatal("changed marker on failed preflight")
					}
					return
				}
				d.cli("boot-off", 0)
				if d.startup != permit || d.running != permit || d.route != [2]string{} || strings.Contains(strings.Join(d.mangle[:], ""), "BLANC_DIRECT") {
					t.Fatal("did not safely release the boot protection")
				}
				if d.earlier[0]+d.rule[1] != early {
					t.Fatal("changed unrelated route")
				}
				for _, cmd := range d.writes {
					if strings.HasPrefix(cmd, "/bin/ndmc ") {
						t.Fatal("changed the already restored WAN", cmd)
					}
				}
				d.cli("off", 0)
			})
		}
	}
}

func TestBootAbortsCleanupOnRenewedDenial(t *testing.T) {
	d := testGuardDevice(t)
	d.cli("on", 0)
	permit := d.running
	d.cli("boot-on", 0)
	deny := d.running
	d.startup, d.running = permit, permit
	d.earlier[0] = "90: from all lookup main\n"
	d.writes = nil
	pendingReads := 0
	d.before = func(cmd string) {
		if cmd == "/bin/ndmc -c show running-config" && strings.Contains(d.marker("boot.enabled"), `"pending":"disable"`) {
			pendingReads++
			if pendingReads == 2 {
				d.startup, d.running = deny, deny
			}
		}
	}
	d.cli("boot-off", 1)
	d.noWrites()
	if pendingReads < 2 || d.running != deny || d.startup != deny || !strings.Contains(d.marker("boot.enabled"), "Policy7") {
		t.Fatal("cleared a renewed native restriction")
	}
}
