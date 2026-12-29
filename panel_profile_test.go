package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise real discovery, marker ownership, guard operations and the HTTP
// handler together. Only RCI, router commands and Xray run on fixtures.
func devicePanel(t *testing.T) (*webClient, *guardDevice) {
	t.Helper()
	d := testGuardDevice(t)
	m, _ := configFixture(t)
	m.Guard, m.StateDir = d.g, d.g.dir
	writeConfigFile(t, filepath.Join(m.StateDir, "password"), randomToken()+"\n")
	app, err := newPanel(m, routerProfile{Address: "10.13.6.9", Prefix: 23, Bridge: "br5"})
	if err != nil {
		t.Fatal(err)
	}
	return &webClient{t: t, app: app}, d
}

func TestPanelProfileAuthenticatedSnapshot(t *testing.T) {
	c, d := devicePanel(t)
	c.send(c.request("/api/state", nil), 401)
	c.send(c.request("/api/login", map[string]string{"password": "wrong"}), 401)
	if len(d.reads) != 0 || len(d.commands) != 0 {
		t.Fatal("unauthenticated device inspection")
	}
	s := c.login()
	if p := s.Profile; p.Arch == "" || p.Address != "10.13.6.9" || p.Prefix != 23 || p.Bridge != "br5" ||
		p.URL != "https://10.13.6.9:9443" || p.Policy != "Policy7" || p.PolicyName != "Xkeen" ||
		p.Mark != "1a2b" || p.Table4 != 4103 || p.Table6 != 7103 || p.WAN != "GigabitEthernet0/Vlan2" || s.HomeError != "" {
		t.Fatalf("missing or incorrect detected profile: %+v", p)
	}
	for range 4 {
		c.probe()
	}
	if strings.Join(d.reads, ",") != "interface,ip,policy,ndmc" {
		t.Fatalf("expected one dashboard snapshot and no polling: %q", d.reads)
	}
	w := c.send(c.request("/api/state", nil), 200)
	if !strings.Contains(w.Body.String(), `"bootMismatch":false`) {
		t.Fatal("the client requires an explicit decision before offering boot activation")
	}
	for _, secret := range []string{"secret-", "203.0.113.2", "192.168.80.1", "PPPoE2", "Policy4", "permit global", "running-config"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("private router data in dashboard: %s", secret)
		}
	}
	if next := c.state("state", nil); next.Profile != s.Profile || next.Revision != s.Revision {
		t.Fatal("an unchanged profile invalidated confirmation")
	}
	d.noWrites()
}

func changeProvider(d *guardDevice) {
	d.interfaces = strings.ReplaceAll(d.interfaces, d.wan, "Ethernet1.35")
	d.running = strings.ReplaceAll(d.running, d.wan, "Ethernet1.35")
	d.startup = strings.ReplaceAll(d.startup, d.wan, "Ethernet1.35")
	d.wan = "Ethernet1.35"
}

func TestPanelProfileStaleConsent(t *testing.T) {
	for _, change := range []string{"WAN", "policy", "mark", "table4", "table6", "provider unavailable"} {
		t.Run(change, func(t *testing.T) {
			c, d := devicePanel(t)
			s := c.login()
			action := "guard"
			switch change {
			case "WAN":
				s = c.state("guard", s.guard(true))
				action = "boot"
				changeProvider(d)
			case "policy":
				d.policies = strings.Replace(d.policies, "Policy7", "Policy8", 1)
				d.running = strings.Replace(d.running, "Policy7", "Policy8", 1)
			case "mark":
				d.policies = strings.Replace(d.policies, "1A2B", "CAFE", 1)
			case "table4":
				d.policies = strings.Replace(d.policies, "4103", "4108", 1)
			case "table6":
				d.policies = strings.Replace(d.policies, "7103", "7109", 1)
			case "provider unavailable":
				d.fail = "ndmc"
			}
			d.writes = nil
			c.send(c.request("/api/"+action, s.guard(true)), 409)
			if next := c.state("state", nil); next.Revision == s.Revision || next.Profile == s.Profile {
				t.Fatal("dashboard did not show the new binding")
			}
			d.noWrites()
		})
	}
}

func TestPanelProfileChangesDuringConsent(t *testing.T) {
	for _, action := range []string{"guard", "boot"} {
		t.Run(action, func(t *testing.T) {
			c, d := devicePanel(t)
			s := c.login()
			if action == "boot" {
				s = c.state("guard", s.guard(true))
			}
			d.writes = nil
			d.before = func(command string) {
				// The HTTP handler has just read RCI but the protected write
				// has not begun. A new provider must require fresh consent.
				if command == "/opt/sbin/ip6tables -w -t filter -S" {
					d.before = nil
					changeProvider(d)
				}
			}
			w := c.send(c.request("/api/"+action, s.guard(true)), 409)
			if !strings.Contains(w.Body.String(), errGuardChanged.Error()) {
				t.Fatal("missing confirmation prompt", w.Body.String())
			}
			d.noWrites()
			s = c.state("state", nil)
			if s.Profile.WAN != "Ethernet1.35" || !c.state(action, s.guard(true)).Guard.Active {
				t.Fatal("new confirmation failed")
			}
		})
	}
}

func TestPanelProfileRefusesClientTargets(t *testing.T) {
	c, d := devicePanel(t)
	s := c.login()
	for _, path := range []string{"/api/guard", "/api/boot"} {
		for _, key := range []string{"profile", "wan", "policy", "bridge", "id", "source", "password"} {
			cmd := s.guard(true)
			cmd[key] = "private-user"
			c.send(c.request(path, cmd), 400)
		}
		req := c.request(path, s.guard(true))
		req.Body = io.NopCloser(strings.NewReader(`{"revision":"` + s.Revision + `","confirm":false,"confirm":true,"enabled":true}`))
		c.send(req, 400)
	}
	d.noWrites()
}

func TestPanelProfileUnavailableLayers(t *testing.T) {
	c, d := devicePanel(t)
	d.policyCode = 503
	s := c.login()
	if s.Profile.PolicyError == "" || s.Profile.Policy != "" || s.Profile.WAN != "" || s.HomeError != "" {
		t.Fatal("did not distinguish policy failure from missing Home")
	}
	c.send(c.request("/api/guard", s.guard(true)), 422)
	d.noWrites()
	s = c.state("import", c.state("state", nil).source(testFeed))
	s = c.state("apply", s.choose(0))
	c.state("restore", s.action())
	d.policyCode, d.fail = 200, "ndmc"
	s = c.state("state", nil)
	if s.Profile.WANError == "" || s.Profile.Policy != "Policy7" || s.Profile.WAN != "" {
		t.Fatal("provider failure lost the detected policy")
	}
	s = c.state("guard", s.guard(true))
	d.writes = nil
	c.send(c.request("/api/boot", s.guard(true)), 422)
	d.noWrites()
	s = c.state("apply", c.state("state", nil).choose(1))
	if !s.Guard.Active || !s.Backup {
		t.Fatal("missing provider prevented an ordinary protected switch")
	}
	d.interfaceCode = 503
	s = c.state("state", nil)
	if s.Profile.Error == "" || !s.Guard.Enabled || s.Guard.Active || !s.EmergencyOff {
		t.Fatal("RCI outage was not visible")
	}
	c.send(c.request("/api/restore", s.action()), 422)
	if off := c.state("guard", s.guard(false)); off.Guard.Enabled || off.Guard.Active {
		t.Fatal("could not explicitly remove owned ordinary filters during RCI outage")
	}
}

func TestPanelProfileUnconfirmedHomeIsReadOnly(t *testing.T) {
	for _, scenario := range []string{"bridge", "address", "prefix", "outage"} {
		t.Run(scenario, func(t *testing.T) {
			c, d := devicePanel(t)
			c.app.fetch = func(context.Context, string) ([]Location, error) { return parseFeed([]byte(testFeed)) }
			s := c.state("import", c.login().source("https://feed.test/secret-link"))
			s = c.state("apply", s.choose(0))
			switch scenario {
			case "bridge":
				if err := os.MkdirAll(filepath.Join(d.d.sysNet, "lan.1", "bridge"), 0700); err != nil {
					t.Fatal(err)
				}
				d.addresses = strings.ReplaceAll(d.addresses, "br5", "lan.1")
			case "address":
				d.addresses = strings.ReplaceAll(d.addresses, "10.13.6.9", "10.13.6.10")
				d.interfaces = strings.ReplaceAll(d.interfaces, "10.13.6.9", "10.13.6.10")
			case "prefix":
				d.addresses = strings.ReplaceAll(d.addresses, "/23", "/24")
				d.interfaces = strings.ReplaceAll(d.interfaces, "255.255.254.0", "255.255.255.0")
			case "outage":
				d.interfaceCode = 503
			}
			c.send(c.request("/api/apply", s.choose(1)), 409)
			next := c.state("state", nil)
			if next.HomeError == "" || !next.Backup || next.Current != s.Current || len(next.Locations) != 3 {
				t.Fatal("unsafe or incomplete read-only dashboard")
			}
			c.app.fetch = func(context.Context, string) ([]Location, error) { t.Fatal("downloaded a feed"); return nil, nil }
			c.app.config.Restart = func() error { t.Fatal("restarted XKeen"); return nil }
			for action, data := range map[string]any{
				"guard": next.guard(true), "boot": next.guard(true), "import": next.source(testFeed),
				"refresh": next.action(), "probe": next.action(), "restore": next.action(), "apply": next.choose(1),
			} {
				c.send(c.request("/api/"+action, data), 422)
			}
			d.noWrites()
		})
	}
}

func TestPanelProfileChangesDuringXrayTest(t *testing.T) {
	for _, protected := range []bool{false, true} {
		c, d := devicePanel(t)
		s := c.state("import", c.login().source(testFeed))
		if protected {
			s = c.state("guard", s.guard(true))
		}
		c.app.config.Test = func(string) error { changeProvider(d); return nil }
		c.app.config.Restart = func() error { t.Fatal("restarted after change of provider"); return nil }
		c.send(c.request("/api/apply", s.choose(0)), 422)
		checkConfigFile(t, filepath.Join(c.app.config.Dir, outboundFile), configOriginal)
		if c.app.config.HasBackup() {
			t.Fatal("created an invalid undo entry")
		}
	}
}

func TestPanelProfileMarkChangeDuringValidationNeverRotatesProtection(t *testing.T) {
	c, d := devicePanel(t)
	s := c.state("import", c.login().source(testFeed))
	s = c.state("guard", s.guard(true))
	saved := d.marker("guard.enabled")
	d.writes = nil
	c.app.config.Test = func(string) error {
		d.policies = strings.Replace(d.policies, "1A2B", "CAFE", 1)
		return nil
	}
	c.app.config.Restart = func() error { t.Fatal("restarted for a different mark"); return nil }
	c.send(c.request("/api/apply", s.choose(0)), 422)
	d.noWrites()
	checkConfigFile(t, filepath.Join(c.app.config.Dir, outboundFile), configOriginal)
	if d.marker("guard.enabled") != saved {
		t.Fatal("changed guard ownership during location selection")
	}
}

func TestPanelProfileBootBindingDrift(t *testing.T) {
	c, d := devicePanel(t)
	s := c.login()
	s = c.state("guard", s.guard(true))
	s = c.state("boot", s.guard(true))
	d.writes = nil
	changeProvider(d)
	c.send(c.request("/api/boot", s.guard(false)), 409)
	stale := c.state("state", nil)
	if !stale.BootMismatch || !stale.Guard.BootEnabled || stale.Guard.BootActive || stale.Profile.WAN != "Ethernet1.35" {
		t.Fatalf("new WAN advertised as the saved boot target: %+v", stale)
	}
	for _, enabled := range []bool{true, false} {
		c.send(c.request("/api/boot", c.state("state", nil).guard(enabled)), 422)
	}
	d.noWrites()
}

func TestPanelProfileUnavailableSnapshotIsNotAHomeDiagnosis(t *testing.T) {
	c, d := devicePanel(t)
	d.g.dir = filepath.Join(d.g.dir, "missing")
	s := c.login()
	if s.HomeError != errGuardState.Error() || s.EmergencyOff || s.Profile.Address != "" || len(d.reads) != 0 {
		t.Fatalf("missing guard snapshot misreported as a detected network issue: %+v", s)
	}
	c.send(c.request("/api/guard", s.guard(true)), 422)
	d.noWrites()
}

func TestPanelProfileBootOwnerIndependentOfFilterHealth(t *testing.T) {
	for _, scenario := range []string{"WAN", "policy and WAN", "corrupt boot", "corrupt guard", "wrong guard", "missing guard", "matching repair", "matching disable"} {
		t.Run(scenario, func(t *testing.T) {
			c, d := devicePanel(t)
			s := c.login()
			s = c.state("guard", s.guard(true))
			s = c.state("boot", s.guard(true))
			if !s.Guard.BootActive || s.BootMismatch {
				t.Fatal("bad initial binding")
			}
			if scenario != "missing guard" {
				d.filter[1] = guardBase + guardEstablished
			}
			switch scenario {
			case "WAN":
				changeProvider(d)
			case "policy and WAN":
				changeProvider(d)
				d.policies = strings.ReplaceAll(d.policies, "Policy7", "Policy8")
				d.running = strings.ReplaceAll(d.running, "Policy7", "Policy8")
				d.startup = strings.ReplaceAll(d.startup, "Policy7", "Policy8")
			case "corrupt boot":
				writeConfigFile(t, d.g.bootPath(), "invalid\n")
			case "corrupt guard":
				writeConfigFile(t, d.g.path(), "invalid\n")
			case "wrong guard":
				writeConfigFile(t, d.g.path(), strings.ReplaceAll(d.marker("guard.enabled"), "Policy7", "Policy8"))
			case "missing guard":
				if err := os.Remove(d.g.path()); err != nil {
					t.Fatal(err)
				}
			}
			d.writes, d.reads = nil, nil
			s = c.state("state", nil)
			if strings.Join(d.reads, ",") != "interface,ip,policy,ndmc" {
				t.Fatal("extra network read", d.reads)
			}
			d.noWrites()
			if !s.Guard.BootEnabled || s.Guard.BootActive {
				t.Fatalf("unverified boot status: %+v", *s.Guard)
			}
			if strings.HasPrefix(scenario, "matching") {
				repair := scenario == "matching repair"
				if s.BootMismatch {
					t.Fatal("known binding hidden")
				}
				after := c.state("boot", s.guard(repair))
				if !after.Guard.Active || after.Guard.BootActive != repair || after.Guard.BootEnabled != repair {
					t.Fatalf("could not recover the saved target: %+v", *after.Guard)
				}
				return
			}
			if !s.BootMismatch {
				t.Fatalf("unverified owner presented for confirmation: %+v", *s.Guard)
			}
			for _, enabled := range []bool{true, false} {
				c.send(c.request("/api/boot", s.guard(enabled)), 422)
			}
			d.noWrites()
		})
	}
}

func TestPanelProfileBootOwnerInRevision(t *testing.T) {
	c, d := devicePanel(t)
	s := c.login()
	s = c.state("guard", s.guard(true))
	c.state("boot", s.guard(true))
	d.filter[1] = guardBase + guardEstablished
	broken := c.state("state", nil)
	d.writes = nil
	saved := d.marker("boot.enabled")
	writeConfigFile(t, d.g.bootPath(), strings.Replace(saved, d.wan, "Ethernet1.35", 1))
	swapped := c.state("state", nil)
	if broken.Revision == swapped.Revision || !swapped.BootMismatch || broken.BootMismatch {
		t.Fatalf("changed owner did not invalidate consent despite unchanged profile and status: %+v", *swapped.Guard)
	}
	c.send(c.request("/api/boot", broken.guard(true)), 409)
	writeConfigFile(t, d.g.bootPath(), saved)
	c.send(c.request("/api/boot", swapped.guard(true)), 409)
	d.noWrites()
}

func TestPanelProfileBootOwnerUnmarkedDeniedProvider(t *testing.T) {
	c, d := devicePanel(t)
	s := c.login()
	s = c.state("guard", s.guard(true))
	d.running, d.startup = fixtureRunning, fixtureRunning
	d.writes, d.reads = nil, nil
	unmanaged := c.state("state", nil)
	if unmanaged.Guard.BootEnabled || unmanaged.Guard.BootActive || !unmanaged.BootMismatch ||
		unmanaged.Revision == s.Revision || !unmanaged.Guard.Active {
		t.Fatalf("unowned denial presented for activation: %+v", *unmanaged.Guard)
	}
	if strings.Join(d.reads, ",") != "interface,ip,policy,ndmc" {
		t.Fatal("extra network read", d.reads)
	}
	c.send(c.request("/api/boot", s.guard(true)), 409)
	c.send(c.request("/api/boot", unmanaged.guard(true)), 422)
	d.noWrites()
}
