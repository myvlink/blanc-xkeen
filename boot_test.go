package main

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

var trialProfile = routerProfile{Bridge: "br0", Address: "192.168.1.1", Prefix: 24, Policy: "Policy0", PolicyName: "Xkeen", Mark: "ffffaaa", Table4: 4096, Table6: 4096, WAN: "PPPoE0"}

const trialRunning = "\x1b[K! $$$ Last change: time\r\nsystem\r\n    name router\r\n!\r\nip policy Policy0\r\n    description Xkeen\r\n    permit global PPPoE0\r\n!\r\nip policy Policy2\r\n    description Ethernet\r\n    permit global PPPoE0\r\n!\r\n\x1b[K"

func trialLocked(s string) string {
	return strings.Replace(s, "    permit global PPPoE0", "    no permit global PPPoE0", 1)
}
func TestBootConfigScope(t *testing.T) {
	before, err := parseBootConfig(policyLines(trialRunning), trialProfile)
	if err != nil || before.locked {
		t.Fatal(err)
	}
	after, err := parseBootConfig(policyLines(trialLocked(strings.Replace(trialRunning, "time", "other", 1))), trialProfile)
	if err != nil || !after.locked || before.rest != after.rest {
		t.Fatal("wrong delta")
	}
	for _, bad := range []string{"", strings.Replace(trialRunning, "Xkeen", "Ethernet", 1), strings.Replace(trialRunning, "PPPoE0", "PPPoE2", 1), strings.Replace(trialRunning, "    description Xkeen", "    description Xkeen\n    permit auto", 1), trialRunning + trialRunning} {
		if _, err := parseBootConfig(policyLines(bad), trialProfile); err == nil {
			t.Fatal("accepted unsafe policy")
		}
	}
}
func TestBootOnlyDeliberateSave(t *testing.T) {
	for _, scenario := range []string{"normal", "unsaved", "racing", "saveFailure", "otherPolicy", "routeFailure"} {
		t.Run(scenario, func(t *testing.T) {
			running, startup := trialRunning, trialRunning
			writes, saves := 0, 0
			if scenario == "unsaved" {
				running = strings.Replace(running, "name router", "name custom", 1)
			}
			if scenario == "otherPolicy" {
				running = strings.Replace(running, "Xkeen", "Ordinary", 1)
			}
			g, fixture := guardTest(t)
			p := trialProfile
			p.Arch, p.URL = entwareArch(runtime.GOARCH), "https://192.168.1.1:9443"
			writeConfigFile(t, g.xkeen, "name_policy=xkeen\ntable_id=111\ntable_mark=0x111\n")
			writeConfigFile(t, g.path(), "ffffaaa\n")
			writeConfigFile(t, g.bootPath(), "Policy0 PPPoE0\n")
			g.run = func(_ string, bin string, args ...string) (string, error) {
				if bin == "/opt/sbin/ip" {
					return fixture.run("", bin, args...)
				}
				if bin != "/bin/ndmc" {
					t.Fatal(bin)
				}
				switch args[1] {
				case "show running-config":
					return running, nil
				case "more startup-config":
					return startup, nil
				case "ip policy Policy0 no permit global PPPoE0":
					writes++
					running = trialLocked(running)
					if scenario == "racing" {
						running = strings.Replace(running, "name router", "name custom", 1)
					}
					return "ok", nil
				case "ip policy Policy0 permit global PPPoE0":
					writes++
					running = strings.Replace(running, "no permit global", "permit global", 1)
					return "ok", nil
				case "copy running-config startup-config":
					saves++
					if scenario == "saveFailure" {
						return "", errors.New("failure")
					}
					startup = running
					return "ok", nil
				default:
					t.Fatalf("unknown command %q", args)
					return "", nil
				}
			}
			check := func() error {
				if scenario == "routeFailure" {
					return errors.New("no blocking rule")
				}
				return nil
			}
			change := func(enable bool) error {
				a, _ := parseBootConfig(policyLines(running), p)
				b, _ := parseBootConfig(policyLines(startup), p)
				return g.changeBootPolicy(p, enable, [2]bootConfig{a, b}, check)
			}
			err := change(true)
			if scenario == "normal" {
				if err != nil || saves != 1 || writes != 1 || startup != trialLocked(trialRunning) {
					t.Fatal("enable", err)
				}
				if change(true) != nil || saves != 1 {
					t.Fatal("unnecessary flash write")
				}
				if change(false) != nil || saves != 2 || startup != trialRunning {
					t.Fatal("disable")
				}
			} else {
				if err == nil || startup != trialRunning || scenario != "saveFailure" && saves != 0 {
					t.Fatal("unsafe commit", err)
				}
				if (scenario == "unsaved" || scenario == "otherPolicy") && writes != 0 {
					t.Fatal("unauthorized edit")
				}
				if strings.Contains(running, "no permit global") {
					t.Fatal("lost rollback")
				}
				if scenario == "racing" && !strings.Contains(running, "name custom") {
					t.Fatal("lost external edit")
				}
			}
		})
	}
}

func TestBootRoutes(t *testing.T) {
	g := &Guard{}
	for _, bad := range []string{"", "default", "missing", "wrong", "via"} {
		g.run = func(_ string, bin string, args ...string) (string, error) {
			if bin != "/opt/sbin/ip" {
				t.Fatal(bin)
			}
			if args[1] == "rule" {
				str := "0: from all lookup local\n100: from all fwmark 0xffffaaa lookup 4096\n101: from all fwmark 0xffffaaa blackhole\n"
				if args[0] == "-6" && bad == "wrong" {
					str = strings.Replace(str, "4096", "4098", 1)
				}
				if args[0] == "-4" && bad == "missing" {
					str = strings.Replace(str, "blackhole", "lookup main", 1)
				}
				return str, nil
			}
			if args[4] == "43111" {
				return "", nil
			}
			if args[4] == "main" {
				return "192.168.1.0/24 dev br0 proto kernel scope link src 192.168.1.1", nil
			}
			if bad == "default" && args[0] == "-4" {
				return "default dev ppp0", nil
			}
			if bad == "via" && args[0] == "-6" {
				return "2000::/3 via 2001:db8::1", nil
			}
			if args[0] == "-6" {
				return "", nil
			}
			return "192.168.1.0/24 dev br0 scope link", nil
		}
		_, v4 := g.routePlan("-4", trialProfile, true, verifyBlocking)
		_, v6 := g.routePlan("-6", trialProfile, true, verifyBlocking)
		if (v4 == nil && v6 == nil) != (bad == "") {
			t.Fatalf("route case %q", bad)
		}
	}
}

func TestBootDirectRules(t *testing.T) {
	g := &Guard{}
	tables := map[string]string{}
	writes := 0
	g.run = func(in, name string, args ...string) (string, error) {
		base := strings.TrimSuffix(name, "-restore")
		if !strings.HasSuffix(name, "-restore") {
			return "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n" + tables[name], nil
		}
		if args[0] == "--test" {
			return "", nil
		}
		writes++
		for _, line := range strings.Split(in, "\n") {
			if strings.HasPrefix(line, "-A ") {
				tables[base] += line + "\n"
			}
			if strings.HasPrefix(line, "-D ") {
				tables[base] = strings.Replace(tables[base], "-A "+line[3:]+"\n", "", 1)
			}
		}
		return "", nil
	}
	direct := func(mark string, repair bool) error {
		saved := trialProfile.guardBinding()
		saved.Pending = "ffffaac"
		scripts, err := g.directPlan(saved, mark)
		if err != nil {
			return err
		}
		if scripts == [2]string{} {
			return nil
		}
		if !repair {
			return errBootDirect
		}
		if err = g.applyDirect(scripts, true); err != nil {
			return err
		}
		return g.applyDirect(scripts, false)
	}
	if direct("ffffaaa", true) != nil || writes != 2 {
		t.Fatal("install")
	}
	for _, f := range guardFamilies {
		s := tables[f.bin]
		if strings.Count(s, "-i br0 -m connmark --mark 0xffffaaa -m mark --mark 0xffffaaa -m set") != 4 ||
			!strings.Contains(s, "geo_exclude"+f.suffix+" dst -m set ! --match-set geo_override"+f.suffix+" dst") ||
			strings.Count(s, "-A PREROUTING -i br0 -m connmark --mark 0xffffaaa -m mark --mark 0x0 -m conntrack --ctstate NEW --ctdir ORIGINAL -m set") != 4 ||
			strings.Count(s, "-j PPE") != 4 || strings.Contains(s, "-j CONNMARK") {
			t.Fatal("unsafe scope")
		}
	}
	if direct("ffffaaa", false) != nil || direct("ffffaaa", true) != nil || writes != 2 {
		t.Fatal("idempotence")
	}
	if direct("ffffaac", true) != nil || writes != 4 {
		t.Fatal("rotation")
	}
	if direct("", true) != nil || writes != 6 {
		t.Fatal("remove")
	}
	tables[guardFamilies[0].bin] = "-A PREROUTING -j ACCEPT -m comment --comment BLANC_DIRECT\n"
	if direct("ffffaaa", true) == nil || writes != 6 {
		t.Fatal("overwrote foreign rule")
	}
}

func TestBootAPI(t *testing.T) {
	c := makePanel(t)
	s := c.login()
	args := func(v clientState, on bool) map[string]any {
		return map[string]any{"revision": v.Revision, "enabled": on, "confirm": true}
	}
	c.send(c.request("/api/boot", args(s, true)), 422)
	s = c.state("state", nil)
	s = c.state("guard", args(s, true))
	a := args(s, true)
	delete(a, "confirm")
	c.send(c.request("/api/boot", a), 400)
	on := c.state("boot", args(s, true))
	if !on.Guard.BootActive || !on.Guard.BootEnabled || !on.Guard.Active {
		t.Fatal("not protected")
	}
	c.send(c.request("/api/boot", args(s, false)), 409)
	c.send(c.request("/api/guard", args(on, false)), 422)
	off := c.state("boot", args(on, false))
	if off.Guard.BootEnabled || off.Guard.BootActive || !off.Guard.Active {
		t.Fatal("base guard lost")
	}
	c.state("guard", args(off, false))
}

func TestBootLocalRoute(t *testing.T) {
	g := &Guard{}
	for _, mode := range []string{"-4", "-6"} {
		var rule, route string
		var wrote int
		g.run = func(_ string, bin string, a ...string) (string, error) {
			if bin != "/opt/sbin/ip" || a[0] != mode {
				t.Fatal("wrong binary or family")
			}
			cmd := strings.Join(a[1:], " ")
			switch cmd {
			case "route show table 43111":
				return route, nil
			case "rule show":
				return "0: from all lookup local\n99: from all fwmark 0x111 lookup 111\n100: from all fwmark 0xffffaaa lookup 4096\n" + rule, nil
			case "route show table 4096":
				return "", nil
			case "route show table 111":
				return "local default dev lo scope host\n", nil
			case "route add local default dev lo table 43111 proto 199":
				route = "local default dev lo proto 199 scope host\n"
			case "rule add pref 110 iif br0 fwmark 0x111 lookup 43111":
				rule = "110: from all fwmark 0x111 iif br0 lookup 43111\n"
			case "rule del pref 110 iif br0 fwmark 0x111 lookup 43111":
				rule = ""
			case "route del local default dev lo table 43111 proto 199":
				route = ""
			default:
				t.Fatal(cmd)
			}
			wrote++
			return "", nil
		}
		local := func(mode string, want, repair bool) error {
			cmds, err := g.routePlan(mode, trialProfile, want, verifyTransition)
			if err != nil {
				return err
			}
			if len(cmds) != 0 && !repair {
				return errBootLocal
			}
			for _, cmd := range cmds {
				if _, err := g.run("", "/opt/sbin/ip", cmd...); err != nil {
					return err
				}
			}
			return nil
		}
		if local(mode, true, false) == nil || wrote != 0 {
			t.Fatal("missing rule was accepted")
		}
		if err := local(mode, true, true); err != nil || wrote != 2 {
			t.Fatal("install", err)
		}
		if err := local(mode, true, false); err != nil || wrote != 2 {
			t.Fatal("verify", err)
		}
		if err := local(mode, false, true); err != nil || wrote != 4 || rule != "" || route != "" {
			t.Fatal("remove", err)
		}
		route = "default dev ppp0"
		if local(mode, true, true) == nil || wrote != 4 {
			t.Fatal("conflict with foreign table")
		}
	}
}

func TestDirectFastNAT(t *testing.T) {
	for _, f := range guardFamilies {
		rules := f.directRules("br0", "ffffaaa")
		if len(rules) != 8 {
			t.Fatal("missing selective PPE rules")
		}
		for i, rule := range rules[:4] {
			match, _, _ := strings.Cut(strings.SplitN(rule, " -m set ", 2)[1], " -m comment ")
			if !strings.Contains(rules[i+4], " -m set "+match+" -m comment ") || strings.Contains(rule, "-j CONNMARK") {
				t.Fatal("sets must match and connmark must survive FORWARD")
			}
		}
		header := "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL\n"
		if old, _, e := f.directSnapshot(header+strings.Join(rules[:4], "\n"), trialProfile.guardBinding(), true); e != nil || len(old) != 4 {
			t.Fatal("cannot upgrade existing rules")
		}
		legacy := "-A POSTROUTING -m connmark --mark 0xffffaaa -m mark --mark 0x0 -m conntrack --ctdir ORIGINAL -m set --match-set user_exclude" + f.suffix + " dst -m comment --comment BLANC_DIRECT_CT -j CONNMARK --set-xmark 0x0/0xffffffff"
		if old, _, e := f.directSnapshot(header+legacy, trialProfile.guardBinding(), true); e != nil || len(old) != 1 {
			t.Fatal("lost 1.4.1 upgrade path")
		}
		if _, _, e := f.directSnapshot(header+strings.Replace(legacy, "--ctdir ORIGINAL", "--ctdir REPLY", 1), trialProfile.guardBinding(), true); e == nil {
			t.Fatal("incorrectly accepted altered legacy rule")
		}
		if _, _, e := f.directSnapshot(header+strings.Replace(rules[4], "--ctdir ORIGINAL", "--ctdir REPLY", 1), trialProfile.guardBinding(), true); e == nil {
			t.Fatal("foreign PPE rule accepted")
		}
	}
}
