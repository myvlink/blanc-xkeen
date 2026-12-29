package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const guardRCI = `{"Policy0":{"description":"Xkeen","mark":"ffffaaa","table4":4096,"table6":4096},"Policy1":{"description":"Work","mark":"ffffaab","table4":4097,"table6":4097}}`

func TestGuardPolicy(t *testing.T) {
	guardPolicy := func(data []byte) string {
		var p routerProfile
		if err := p.readPolicy(data, "Xkeen"); err != nil {
			return ""
		}
		return p.Mark
	}
	for _, tc := range []struct{ raw, want string }{
		{guardRCI, "ffffaaa"},
		{`{"Policy4":{"description":"xKEEN","mark":"00000ABC","table4":4096,"table6":4096}}`, "abc"},
		{`{"Policy2":{"description":"Xkeen","mark":"1234","table4":4096,"table6":4096}}`, "1234"},
		{`{"Policy0":{"description":"Xkeen","mark":"ffffffff","table4":4096,"table6":4096}}`, "ffffffff"},
		{`{"Policy0":{"description":"Xkeen +","mark":"f","table4":4096,"table6":4096}}`, ""},
		{`{"Policy0":{"description":"Xkeen","mark":"f","mark":"b","table4":4096,"table6":4096}}`, ""},
		{`{"Policy0":{"description":"Xkeen","mark":"f","table4":4096,"table6":4096},"Policy0":{}}`, ""},
		{strings.Replace(guardRCI, "Work", "XKEEN", 1), ""},
		{strings.Replace(guardRCI, "ffffaab", "0FFFFAAA", 1), ""},
		{`{"Policy0":{"description":"Xkeen","mark":123}}`, ""},
		{guardRCI + "{}", ""},
		{`{}`, ""},
	} {
		if got := guardPolicy([]byte(tc.raw)); got != tc.want {
			t.Errorf("policy %s = %q, want %q", tc.raw, got, tc.want)
		}
	}
	for _, mark := range []string{"", " ", "0", "00000000", "ffffaaag", "0xffffaaa", "1\n", "+1", "-1", "000000001", "fffffffff", "1/ff", "1 -j RETURN"} {
		if got := guardPolicy([]byte(strings.Replace(guardRCI, "ffffaaa", mark, 1))); got != "" {
			t.Errorf("accepted invalid mark %q as %q", mark, got)
		}
	}
}

const (
	guardBase        = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
	guardEstablished = "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
	guardJump        = "-A FORWARD -i br0 -m connmark --mark 0xffffaaa -j BLANC_GUARD\n"
	guardV4          = `-A BLANC_GUARD -o br0 -j RETURN
-A BLANC_GUARD -d 10.0.0.0/8 -j RETURN
-A BLANC_GUARD -d 172.16.0.0/12 -j RETURN
-A BLANC_GUARD -d 192.168.0.0/16 -j RETURN
-A BLANC_GUARD -d 169.254.0.0/16 -j RETURN
-A BLANC_GUARD -d 224.0.0.0/4 -j RETURN
-A BLANC_GUARD -d 255.255.255.255/32 -j RETURN
-A BLANC_GUARD -m set --match-set geo_exclude dst -m set ! --match-set geo_override dst -j RETURN
-A BLANC_GUARD -m set --match-set user_exclude src -j RETURN
-A BLANC_GUARD -m set --match-set user_exclude dst -j RETURN
-A BLANC_GUARD -m set --match-set ext_exclude dst -j RETURN
-A BLANC_GUARD -j DROP
`
	guardV6 = `-A BLANC_GUARD -o br0 -j RETURN
-A BLANC_GUARD -d fc00::/7 -j RETURN
-A BLANC_GUARD -d fe80::/10 -j RETURN
-A BLANC_GUARD -d ff00::/8 -j RETURN
-A BLANC_GUARD -m set --match-set geo_exclude6 dst -m set ! --match-set geo_override6 dst -j RETURN
-A BLANC_GUARD -m set --match-set user_exclude6 src -j RETURN
-A BLANC_GUARD -m set --match-set user_exclude6 dst -j RETURN
-A BLANC_GUARD -m set --match-set ext_exclude6 dst -j RETURN
-A BLANC_GUARD -j DROP
`
	guardHeader = guardBase + "-N BLANC_GUARD\n-A INPUT -i eth0 (public) -j ACCEPT\n"
)

func TestGuardCheckAndRestore(t *testing.T) {
	for i, body := range []string{guardV4, guardV6} {
		f := guardFamilies[i]
		want := "*filter\n:BLANC_GUARD - [0:0]\n" + body + "-I FORWARD 1 -i br0 -m connmark --mark 0xffffaaa -j BLANC_GUARD\nCOMMIT\n"
		v, err := f.parse(guardBase+guardEstablished, "br0")
		if err != nil || !v.empty() || v.restore(f, "ffffaaa") != want {
			t.Fatalf("install %d: %v\n%s", i, err, v.restore(f, "ffffaaa"))
		}
		ok := guardHeader + guardJump + guardEstablished + body
		v, err = f.parse(ok, "br0")
		if err != nil || !v.active(f, "ffffaaa") || v.active(f, "ffffaab") {
			t.Fatalf("verification %d: %v, %v", i, v, err)
		}
		off := "*filter\n-D FORWARD -i br0 -m connmark --mark 0xffffaaa -j BLANC_GUARD\n-F BLANC_GUARD\n-X BLANC_GUARD\nCOMMIT\n"
		if got := v.restore(f, ""); got != off {
			t.Errorf("unsafe removal:\n%s", got)
		}
		for _, bad := range []string{
			guardHeader + guardEstablished + guardJump + body, guardHeader + guardJump + guardJump + body,
			guardHeader + guardEstablished + body, guardHeader + guardJump,
			strings.Replace(ok, "-j DROP", "-j RETURN", 1),
			strings.Replace(ok, " -m set !", " -m set", 1),
			strings.Replace(ok, "-o br0", "-m dscp --dscp 0x01", 1),
			ok + "-A BLANC_GUARD -j RETURN\n",
		} {
			v, err = f.parse(bad, "br0")
			if err != nil || v.active(f, "ffffaaa") {
				t.Errorf("missed repairable drift: %v\n%s", err, bad)
			}
			script := v.restore(f, "ffffaaa")
			if !strings.Contains(script, body) || strings.Count(script, "-D FORWARD ") != strings.Count(bad, guardJump) {
				t.Errorf("bad repair:\n%s", script)
			}
		}
		for _, foreign := range []string{
			"", guardHeader + "-A BLANC_GUARD -j ACCEPT\n",
			ok + "-A OUTPUT -j BLANC_GUARD\n", ok + "-A INPUT -g BLANC_GUARD\n",
			strings.Replace(ok, "-i br0", "-i br1", 1),
			strings.Replace(ok, "0xffffaaa", "0x0", 1),
		} {
			if _, err := f.parse(foreign, "br0"); err == nil {
				t.Errorf("unsafe to rewrite:\n%s", foreign)
			}
		}
	}
}

// Fixtures are independent of the generator. Model only kernel snapshots at
// commit boundaries, never invoke the host firewall or a real HTTP listener.
type guardFixture struct {
	t                    *testing.T
	rci                  string
	code                 int
	table, after, tested [2]string
	commands             []string
	fail                 string
	reads                int
}

func (s *guardFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	s.reads++
	if req.Method == "GET" && req.URL.String() == "http://127.0.0.1:79/rci/show/interface" {
		data := strings.NewReplacer("GigabitEthernet0/Vlan2", "PPPoE0", "10.13.6.9", "192.168.1.1", "255.255.254.0", "255.255.255.0").Replace(fixtureInterfaces)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data)), Header: make(http.Header)}, nil
	}
	if req.Method != "GET" || req.URL.String() != "http://127.0.0.1:79/rci/show/ip/policy" {
		s.t.Errorf("unexpected request %s %s", req.Method, req.URL)
	}
	if _, ok := req.Context().Deadline(); !ok {
		s.t.Error("RCI without timeout")
	}
	if s.code == 0 {
		return nil, errors.New("private RCI data")
	}
	return &http.Response{StatusCode: s.code, Body: io.NopCloser(strings.NewReader(s.rci)), Header: make(http.Header)}, nil
}

func (s *guardFixture) run(stdin, name string, args ...string) (string, error) {
	command := name + " " + strings.Join(args, " ")
	if command == "/opt/sbin/ip -o -4 addr show" {
		return "28: br0 inet 192.168.1.1/24 scope global br0", nil
	}
	s.commands = append(s.commands, command)
	if command == s.fail {
		return "", errors.New("private firewall data")
	}
	if name == "/opt/sbin/ipset" {
		if stdin != "" || len(args) != 6 || args[0] != "create" || args[3] != "family" || args[5] != "-exist" {
			s.t.Errorf("unsafe ipset: %s", command)
		}
		return "", nil
	}
	for i, path := range []string{"/opt/sbin/iptables", "/opt/sbin/ip6tables"} {
		switch command {
		case path + " -w -t filter -S":
			return s.table[i], nil
		case path + "-restore --test --noflush":
			s.tested[i] = stdin
			return "", nil
		case path + "-restore --noflush":
			if stdin == "" || stdin != s.tested[i] {
				s.t.Errorf("untested update %s", command)
			}
			if strings.Contains(stdin, "-X BLANC_GUARD") {
				s.table[i] = guardBase + guardEstablished
			} else {
				s.table[i] = s.after[i]
			}
			return "", nil
		}
	}
	s.t.Errorf("unexpected command %q", command)
	return "", errors.New("unexpected command")
}

func guardTest(t *testing.T) (*Guard, *guardFixture) {
	s := &guardFixture{t: t, rci: guardRCI, code: 200}
	for i, body := range []string{guardV4, guardV6} {
		s.table[i] = guardBase + guardEstablished
		s.after[i] = guardHeader + guardJump + guardEstablished + body
	}
	sysNet := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sysNet, "br0", "bridge"), 0700); err != nil {
		t.Fatal(err)
	}
	return &Guard{dir: t.TempDir(), run: s.run, transport: s, sysNet: sysNet, xkeen: filepath.Join(sysNet, "S05xkeen")}, s
}

func TestGuardLifecycle(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Ensure(); err != nil || len(s.commands) != 0 || s.reads != 0 {
		t.Fatal("disabled ensure", err)
	}
	if st := g.Status(); st != (GuardStatus{}) {
		t.Fatal("initial status", st)
	}
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(g.dir, "guard.enabled")
	info, err := os.Stat(state)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permissions", info, err)
	}
	if data, err := os.ReadFile(state); err != nil || !strings.Contains(string(data), `"mark":"ffffaaa"`) {
		t.Fatalf("marker: %q %v", data, err)
	}
	for _, suffix := range []string{"", "6"} {
		for _, name := range []string{"geo_exclude", "geo_override", "user_exclude", "ext_exclude"} {
			kind := "hash:net"
			if name == "ext_exclude" {
				kind = "hash:ip"
			}
			want := "/opt/sbin/ipset create " + name + suffix + " " + kind + " family inet" + suffix + " -exist"
			if !slices.Contains(s.commands, want) {
				t.Errorf("missing %q", want)
			}
		}
	}
	s.commands = nil
	if got := g.Status(); got != (GuardStatus{Enabled: true, Active: true}) {
		t.Fatalf("on: %+v", got)
	}
	if err := g.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range s.commands {
		if !strings.HasSuffix(cmd, " -w -t filter -S") {
			t.Errorf("changed intact rules: %s", cmd)
		}
	}
	if len(s.commands) != 6 {
		t.Fatalf("expected one snapshot per family and check, got %q", s.commands)
	}
	s.table[1] = guardHeader + guardEstablished + guardJump + guardV6
	if st := g.Status(); !st.Enabled || st.Active || st.Error == "" {
		t.Fatalf("out of order: %+v", st)
	}
	s.commands = nil
	if err := g.Ensure(); err != nil || !g.Status().Active {
		t.Fatal("repair", err)
	}
	if slices.Contains(s.commands, "/opt/sbin/iptables-restore --noflush") {
		t.Fatal("rewrote working IPv4")
	}
	s.code = 0
	if err := g.Set(false); err != nil {
		t.Fatal("off must not depend on RCI", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("marker still present: %v", err)
	}
	if st := g.Status(); st != (GuardStatus{}) {
		t.Fatal("off", st)
	}
	s.table[0] = s.after[0]
	if st := g.Status(); st.Enabled || st.Active || st.Error == "" {
		t.Fatal("orphan", st)
	}
	if err := g.Set(false); err != nil || g.Status().Error != "" {
		t.Fatal("clean orphan", err)
	}
}

func TestGuardRecoveryAndRevalidation(t *testing.T) {
	g, s := guardTest(t)
	for _, code := range []int{0, 503, 403, 200} {
		s.code, s.rci = code, "{}"
		if err := g.Set(true); err == nil || len(s.commands) != 0 || strings.Contains(err.Error(), "private") {
			t.Fatal("first enable without policy", code, err)
		}
	}
	s.code, s.rci = 200, guardRCI
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	s.code = 0
	s.table[0] = guardBase + guardEstablished
	if err := g.Ensure(); err == nil || s.table != s.after || strings.Contains(err.Error(), "private") {
		t.Fatal("missing RCI on boot", err)
	}
	if st := g.Status(); !st.Enabled || st.Error == "" || strings.Contains(st.Error, "private") {
		t.Fatal(st)
	}
	s.code = 200
	s.rci = strings.Replace(guardRCI, "Work", "Xkeen", 1)
	s.commands = nil
	if err := g.Ensure(); err == nil || len(s.commands) != 0 || s.table != s.after {
		t.Fatal("ambiguity", err)
	}
	s.rci = strings.Replace(guardRCI, "ffffaaa", "ff001", 1)
	if st := g.Status(); st.Active || !st.Enabled || st.Error == "" {
		t.Fatal("policy drift", st)
	}
	for i := range s.after {
		s.after[i] = strings.Replace(s.after[i], "ffffaaa", "ff001", 1)
	}
	if err := g.Ensure(); err != nil || !g.Status().Active {
		t.Fatal("new mark", err)
	}
	for _, script := range s.tested {
		if !strings.Contains(script, "-D FORWARD -i br0 -m connmark --mark 0xffffaaa -j BLANC_GUARD\n") || !strings.Contains(script, "-I FORWARD 1 -i br0 -m connmark --mark 0xff001 -j BLANC_GUARD\n") {
			t.Errorf("bad rotation: %s", script)
		}
	}
	state := filepath.Join(g.dir, "guard.enabled")
	if err := os.WriteFile(state, []byte("0xabc\n-j RETURN"), 0600); err != nil {
		t.Fatal(err)
	}
	if st := g.Status(); !st.Enabled || st.Active || st.Error == "" {
		t.Fatal("damaged marker", st)
	}
	if err := g.Ensure(); err == nil {
		t.Fatal("accepted corrupt state")
	}
}

func TestGuardFailureKeepsIntent(t *testing.T) {
	for _, fail := range []string{
		"/opt/sbin/ipset create geo_exclude6 hash:net family inet6 -exist",
		"/opt/sbin/ip6tables-restore --test --noflush",
		"/opt/sbin/ip6tables-restore --noflush",
		"lost commit",
	} {
		t.Run(fail, func(t *testing.T) {
			g, s := guardTest(t)
			s.fail = fail
			if fail == "lost commit" {
				s.after[1] = guardBase + guardEstablished
			}
			if err := g.Set(true); err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unsafe error", err)
			}
			if st := g.Status(); !st.Enabled || st.Active || st.Error == "" || strings.Contains(st.Error, "private") {
				t.Fatal("false success", st)
			}
			if fail == "/opt/sbin/ip6tables-restore --noflush" && s.table[0] != s.after[0] {
				t.Fatal("removed v4 after v6 error")
			}
			s.fail = ""
			s.after[1] = guardHeader + guardJump + guardEstablished + guardV6
			if err := g.Ensure(); err != nil || !g.Status().Active {
				t.Fatal("retry", err)
			}
		})
	}
}

func TestGuardFirstEnableRequiresBothSnapshots(t *testing.T) {
	g, s := guardTest(t)
	s.table[1] = guardHeader + guardJump + guardEstablished + "-A BLANC_GUARD -j ACCEPT\n"
	before := s.table
	for _, fail := range []string{"/opt/sbin/ip6tables -w -t filter -S", ""} {
		s.fail = fail
		if err := g.Set(true); err == nil || s.table != before {
			t.Errorf("first enable changed rules with unverified ownership: %v", err)
		}
		if _, err := os.Stat(g.path()); !os.IsNotExist(err) {
			t.Errorf("created marker before validating ownership: %v", err)
		}
		if st := g.Status(); st.Enabled || st.Active || st.Error == "" {
			t.Errorf("wrong status: %+v", st)
		}
	}
	for _, cmd := range s.commands {
		if !strings.HasSuffix(cmd, " -w -t filter -S") {
			t.Errorf("unexpected mutation: %s", cmd)
			break
		}
	}
}

func TestGuardRotationPreservesPreviousMarkUntilVerified(t *testing.T) {
	for _, fail := range []string{"/opt/sbin/ip6tables -w -t filter -S", "/opt/sbin/ip6tables-restore --noflush", "lost commit"} {
		t.Run(fail, func(t *testing.T) {
			g, s := guardTest(t)
			if err := g.Set(true); err != nil {
				t.Fatal(err)
			}
			s.table[1] = guardHeader + guardJump + guardEstablished + "-A BLANC_GUARD -j ACCEPT\n"
			before := s.table
			s.rci = strings.Replace(guardRCI, "ffffaaa", "ab00", 1)
			for i := range s.after {
				s.after[i] = strings.Replace(s.after[i], "ffffaaa", "ab00", 1)
			}
			newRules := s.after
			s.fail = fail
			if fail == "lost commit" {
				s.after[1] = before[1]
			}
			if err := g.Ensure(); err == nil {
				t.Fatal("false rotation success")
			}
			if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ffffaaa"`) {
				t.Errorf("lost old marker: %q %v", data, err)
			}
			if fail == "/opt/sbin/ip6tables -w -t filter -S" {
				if s.table != before {
					t.Error("rotated without seeing both families")
				}
			} else if s.table[0] != newRules[0] || s.table[1] != before[1] {
				t.Error("expected partial rotation")
			}
			s.fail = ""
			s.after = newRules
			if err := g.Ensure(); err != nil || s.table != newRules || !g.Status().Active {
				t.Errorf("retry did not repair original chain: %v", err)
			}
			if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ab00"`) || strings.Contains(string(data), `"pending"`) {
				t.Errorf("missing verified marker: %q %v", data, err)
			}
		})
	}
}

func TestGuardFailedOffRestoresProtection(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	s.fail = "/opt/sbin/ip6tables-restore --noflush"
	if err := g.Set(false); err == nil {
		t.Fatal("off falsely succeeded")
	}
	if st := g.Status(); !st.Enabled || !st.Active {
		t.Fatal("lost working rules", st)
	}
}

func TestGuardFailedOffPreservesPartialRotation(t *testing.T) {
	for _, tc := range []struct {
		fail     string
		restored int
	}{
		{"/opt/sbin/ip6tables -w -t filter -S", 0},
		{"/opt/sbin/ip6tables-restore --test --noflush", 0},
		{"/opt/sbin/ip6tables-restore --noflush", 1},
		{"verification", 2},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			g, s := guardTest(t)
			if err := g.Set(true); err != nil {
				t.Fatal(err)
			}
			// IPv4 has rotated, IPv6 and the marker still refer to the old policy.
			s.rci = strings.Replace(guardRCI, "ffffaaa", "ab00", 1)
			s.after[0] = strings.Replace(s.after[0], "ffffaaa", "ab00", 1)
			s.fail = "/opt/sbin/ip6tables-restore --noflush"
			if err := g.Ensure(); err == nil || s.table != s.after {
				t.Fatal("expected partial rotation", err)
			}
			s.fail, s.code = tc.fail, 0
			var restored []string
			g.run = func(in, name string, args ...string) (string, error) {
				if s.fail == "verification" && name == "/opt/sbin/ip6tables" && s.table[1] == guardBase+guardEstablished {
					s.fail = ""
					return "", errors.New("verification failed")
				}
				if slices.Equal(args, []string{"--noflush"}) {
					if tc.restored == 0 {
						t.Fatal("preflight error must not change either family")
					}
					if strings.Contains(in, "-I FORWARD") {
						restored = append(restored, name)
						mark := map[string]string{"/opt/sbin/iptables-restore": "ab00", "/opt/sbin/ip6tables-restore": "ffffaaa"}[name]
						if !strings.Contains(in, "-I FORWARD 1 -i br0 -m connmark --mark 0x"+mark+" -j BLANC_GUARD\n") {
							t.Errorf("%s restored the wrong mark, want %s:\n%s", name, mark, in)
						}
					}
				}
				return s.run(in, name, args...)
			}
			if err := g.Set(false); err == nil || s.table != s.after || len(restored) != tc.restored {
				t.Fatalf("failed off: %v, restored %v", err, restored)
			}
			if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ffffaaa"`) {
				t.Fatalf("changed marker: %q %v", data, err)
			}
		})
	}
}

func TestGuardConcurrentAndCLI(t *testing.T) {
	g, s := guardTest(t)
	var out, stderr bytes.Buffer
	for _, args := range [][]string{nil, {"other"}, {"on", "on"}} {
		if code := g.command(args, &out, &stderr); code != 2 || len(s.commands) != 0 {
			t.Fatalf("invalid command: %v %d", args, code)
		}
	}
	if code := g.command([]string{"on"}, &out, &stderr); code != 0 {
		t.Fatal(code)
	}
	var wg sync.WaitGroup
	for range 5 {
		// Each caller has a private command log. The shared state between
		// processes is the directory, not Go memory protected by flock.
		own := &guardFixture{t: t, code: 200, rci: guardRCI, table: s.table}
		other := &Guard{dir: g.dir, run: own.run, transport: own, sysNet: g.sysNet, xkeen: g.xkeen}
		wg.Go(func() {
			if err := other.Ensure(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if code := g.command([]string{"status"}, &out, &stderr); code != 0 {
		t.Fatal(code)
	}
	var payload map[string]bool
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil || len(payload) != 2 || !payload["enabled"] || !payload["active"] {
		t.Fatal(out.String())
	}
	s.fail = "/opt/sbin/iptables -w -t filter -S"
	if code := g.command([]string{"ensure"}, &out, &stderr); code != 1 || strings.Contains(stderr.String(), "private") {
		t.Fatal(code, stderr.String())
	}
	out.Reset()
	if code := g.command([]string{"status"}, &out, &stderr); code != 1 || !strings.Contains(out.String(), `"error":`) {
		t.Fatal(code, out.String())
	}
	s.fail = ""
	if code := g.command([]string{"off"}, &out, &stderr); code != 0 {
		t.Fatal(code)
	}
}

func TestGuardHoldsDirectoryLock(t *testing.T) {
	g, s := guardTest(t)
	second, err := os.Open(g.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	tryLock := func() error { return syscall.Flock(int(second.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
	g.run = func(in, name string, args ...string) (string, error) {
		if err := tryLock(); err != syscall.EWOULDBLOCK {
			t.Fatalf("second descriptor not excluded during %q: %v", name, err)
		}
		return s.run(in, name, args...)
	}
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	if err := tryLock(); err != nil {
		t.Fatalf("lock not released after Set: %v", err)
	}
}

func TestGuardExplicitRecoveryOnlyForRegularStateFile(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(g.dir, "guard.enabled")
	for _, enabled := range []bool{true, false} {
		if err := os.WriteFile(state, []byte("corrupted\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := g.Ensure(); err == nil {
			t.Fatal("allowed switching with damaged state")
		}
		if !enabled {
			s.code = 0
		}
		if err := g.Set(enabled); err != nil {
			t.Fatalf("explicit recovery with enabled=%v: %v", enabled, err)
		}
		if got := g.Status(); got != (GuardStatus{Enabled: enabled, Active: enabled}) {
			t.Fatal(got)
		}
	}
	target := filepath.Join(g.dir, "other")
	if err := os.WriteFile(target, []byte("ffffaaa\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, state); err != nil {
		t.Fatal(err)
	}
	s.code = 200
	s.commands = nil
	if g.Set(true) == nil || g.Set(false) == nil || g.Ensure() == nil || len(s.commands) != 0 {
		t.Fatal("followed or replaced symbolic link")
	}
	if dest, err := os.Readlink(state); err != nil || dest != target {
		t.Fatal("changed symbolic link", dest, err)
	}
}

func TestGuardFailedOffRestoresIPv4EvenIfIPv6ReadAlsoFails(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	v6Failed := false
	g.run = func(in, name string, args ...string) (string, error) {
		if name == "/opt/sbin/ip6tables-restore" && slices.Equal(args, []string{"--noflush"}) {
			if s.table[0] != guardBase+guardEstablished {
				t.Fatal("expected IPv4 to have been removed first")
			}
			v6Failed = true
			s.fail = "/opt/sbin/ip6tables -w -t filter -S"
			return "", errors.New("IPv6 restore failed")
		}
		return s.run(in, name, args...)
	}
	if err := g.Set(false); err == nil || !v6Failed {
		t.Fatal("missing IPv6 error", err)
	}
	if s.table[0] != s.after[0] {
		t.Fatal("IPv4 left open after failed IPv6 commit and read")
	}
	if st := g.Status(); !st.Enabled || st.Active || st.Error == "" {
		t.Fatal("false success", st)
	}
	s.fail = ""
	if st := g.Status(); !st.Enabled || !st.Active || st.Error != "" {
		t.Fatal("rollback incomplete", st)
	}
}

func TestGuardEnsureRepairsAvailableFamily(t *testing.T) {
	for _, tc := range []struct {
		fail    string
		lost    int
		offline bool
	}{
		{"/opt/sbin/ip6tables -w -t filter -S", 0, false},
		{"/opt/sbin/ip6tables -w -t filter -S", 0, true},
		{"/opt/sbin/iptables -w -t filter -S", 1, false},
		{"/opt/sbin/iptables-restore --test --noflush", 1, false},
		{"/opt/sbin/iptables-restore --noflush", 1, false},
	} {
		g, s := guardTest(t)
		if err := g.Set(true); err != nil {
			t.Fatal(err)
		}
		s.table = [2]string{guardBase + guardEstablished, guardBase + guardEstablished}
		s.fail = tc.fail
		if tc.offline {
			s.code = 0
		}
		if err := g.Ensure(); err == nil {
			t.Errorf("%+v: reported success with one family missing", tc)
		}
		if s.table[tc.lost] != s.after[tc.lost] {
			t.Errorf("%+v: available family not restored", tc)
		}
		if st := g.Status(); !st.Enabled || st.Active || st.Error == "" {
			t.Fatal("false success", st)
		}
	}
}

func TestGuardRejectsForeignChainWithoutMarker(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		for _, mark := range []string{"ffffaab", "ffffaaa"} {
			g, s := guardTest(t)
			s.table[1] = guardHeader + strings.Replace(guardJump, "ffffaaa", mark, 1) + guardEstablished + "-A BLANC_GUARD -j ACCEPT\n"
			before := s.table
			for range 2 {
				if err := g.Set(enabled); err == nil || s.table != before {
					t.Errorf("enabled=%v mark=%s: changed foreign chain", enabled, mark)
				}
				if _, err := os.Stat(g.path()); !os.IsNotExist(err) {
					t.Errorf("claimed foreign chain: %v", err)
				}
			}
			for _, cmd := range s.commands {
				if !strings.HasSuffix(cmd, " -w -t filter -S") {
					t.Errorf("unexpected mutation for foreign chain: %s", cmd)
					break
				}
			}
		}
	}
}

func TestGuardRepairsOwnCorruptedRules(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	s.table[1] = guardHeader + guardJump + guardEstablished + "-A BLANC_GUARD -j ACCEPT\n"
	if err := g.Ensure(); err != nil || s.table != s.after || !g.Status().Active {
		t.Fatal("repair", err)
	}
}

func TestGuardRotationCannotAdoptForeignChainOnRetry(t *testing.T) {
	g, s := guardTest(t)
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	s.rci = strings.Replace(guardRCI, "ffffaaa", "ab00", 1)
	s.table[0] = guardHeader + strings.Replace(guardJump, "ffffaaa", "ab00", 1) + guardEstablished + "-A BLANC_GUARD -j ACCEPT\n"
	before := s.table
	for range 2 {
		if err := g.Ensure(); err == nil || s.table != before {
			t.Fatal("rotation changed rules despite a conflict", err)
		}
		if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ffffaaa"`) {
			t.Fatalf("changed prior ownership proof: %q %v", data, err)
		}
	}
}

func TestGuardRCIOutageAfterPartialRotation(t *testing.T) {
	for live, path := range []string{"/opt/sbin/iptables", "/opt/sbin/ip6tables"} {
		t.Run(path, func(t *testing.T) {
			g, s := guardTest(t)
			if err := g.Set(true); err != nil {
				t.Fatal(err)
			}
			old := s.table
			s.rci = strings.Replace(guardRCI, "ffffaaa", "ab00", 1)
			for i := range s.after {
				s.after[i] = strings.Replace(s.after[i], "ffffaaa", "ab00", 1)
			}
			other := 1 - live
			s.fail = []string{"/opt/sbin/iptables-restore --noflush", "/opt/sbin/ip6tables-restore --noflush"}[other]
			if err := g.Ensure(); err == nil || s.table[live] != s.after[live] || s.table[other] != old[other] {
				t.Fatal("expected partial rotation", err)
			}
			s.fail, s.code = "", 0
			s.commands = nil
			if err := g.Ensure(); err == nil {
				t.Fatal("allowed switching without RCI")
			}
			for _, cmd := range s.commands {
				if !strings.HasSuffix(cmd, " -w -t filter -S") {
					t.Errorf("rewrote an active family with conflicting marks: %s", cmd)
					break
				}
			}
			s.table[other] = guardBase + guardEstablished
			s.commands = nil
			s.tested = [2]string{}
			if err := g.Ensure(); err == nil {
				t.Fatal("allowed switching with unconfirmed policy")
			}
			if slices.Contains(s.commands, path+"-restore --noflush") {
				t.Error("rolled active family back to stale cached mark")
			}
			if !strings.Contains(s.tested[other], "-I FORWARD 1 -i br0 -m connmark --mark 0xab00 -j BLANC_GUARD\n") || s.table != s.after {
				t.Fatal("missing family not restored from the verified live chain")
			}
			if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ffffaaa"`) {
				t.Fatalf("persisted a mark without RCI: %q %v", data, err)
			}
			s.code = 200
			if err := g.Ensure(); err != nil || !g.Status().Active {
				t.Fatal("RCI recovery", err)
			}
			if data, err := os.ReadFile(g.path()); err != nil || !strings.Contains(string(data), `"mark":"ab00"`) || strings.Contains(string(data), `"pending"`) {
				t.Fatalf("did not save confirmed mark: %q %v", data, err)
			}
		})
	}
}

func TestGuardEntwareBootEnvironment(t *testing.T) {
	const lib = "/opt/lib:/opt/usr/lib:/lib:/usr/lib"
	t.Setenv("LD_LIBRARY_PATH", lib)
	t.Setenv("LD_BIND_NOW", "1")
	t.Setenv("PATH", "/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin")
	for _, operation := range []string{"show running-config", "more startup-config", "ip policy Policy0 no permit global PPPoE0", "copy running-config startup-config"} {
		cmd := guardExec(t.Context(), "/bin/ndmc", "-c", operation)
		for _, entry := range cmd.Environ() {
			if strings.HasPrefix(entry, "LD_") || strings.HasPrefix(entry, "PATH=") && strings.Contains(entry, "/opt/") {
				t.Fatal("ndmc inherited Entware loader or executable path")
			}
		}
		if !slices.Equal(cmd.Args, []string{"/bin/ndmc", "-c", operation}) {
			t.Fatal("changed CLI arguments")
		}
	}
	if !slices.Contains(guardExec(t.Context(), "/opt/sbin/iptables", "-S").Environ(), "LD_LIBRARY_PATH="+lib) || os.Getenv("LD_LIBRARY_PATH") != lib {
		t.Fatal("modified Entware or parent environment")
	}
}
