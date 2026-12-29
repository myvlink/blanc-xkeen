package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RCI supplies an unprefixed hexadecimal uint32. Never pass the original
// string to xtables, even when it comes from the saved state.
func guardMark(value string) string {
	if len(value) > 8 {
		return ""
	}
	mark, err := strconv.ParseUint(value, 16, 32)
	if err != nil || mark == 0 {
		return ""
	}
	return strconv.FormatUint(mark, 16)
}

type guardFamily struct {
	bin, suffix string
	local       []string
}

var guardFamilies = []guardFamily{
	{"/opt/sbin/iptables", "", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}},
	{"/opt/sbin/ip6tables", "6", []string{"fc00::/7", "fe80::/10", "ff00::/8"}},
}

func (f guardFamily) rules(bridge string) []string {
	rules := []string{"-A BLANC_GUARD -o " + bridge + " -j RETURN"}
	for _, prefix := range f.local {
		rules = append(rules, "-A BLANC_GUARD -d "+prefix+" -j RETURN")
	}
	s := f.suffix
	return append(rules,
		"-A BLANC_GUARD -m set --match-set geo_exclude"+s+" dst -m set ! --match-set geo_override"+s+" dst -j RETURN",
		"-A BLANC_GUARD -m set --match-set user_exclude"+s+" src -j RETURN",
		"-A BLANC_GUARD -m set --match-set user_exclude"+s+" dst -j RETURN",
		"-A BLANC_GUARD -m set --match-set ext_exclude"+s+" dst -j RETURN",
		"-A BLANC_GUARD -j DROP")
}

const (
	guardMatch  = " -m connmark --mark 0x"
	guardTarget = " -j BLANC_GUARD"
)

type guardView struct {
	bridge       string
	chain, first bool
	marks, rules []string
}

func (v guardView) empty() bool { return !v.chain }

func (v guardView) active(f guardFamily, mark string) bool {
	return v.first && len(v.marks) == 1 && v.marks[0] == mark && slices.Equal(v.rules, f.rules(v.bridge))
}

var errGuardRules = errors.New("Не удалось подтвердить правила защиты IPv4 и IPv6.")

// Parse only our chain and references to it. Never replay arbitrary -S output
// (including Keenetic's interface annotations) in an iptables-restore script.
func (f guardFamily) parse(table, bridge string) (guardView, error) {
	v := guardView{bridge: bridge}
	match := func(name string) bool {
		if !bridgeID.MatchString(name) || v.bridge != "" && name != v.bridge {
			return false
		}
		v.bridge = name
		return true
	}
	var policy, forward bool
	for raw := range strings.SplitSeq(table, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "-P FORWARD "):
			policy = true
		case line == "-N BLANC_GUARD":
			v.chain = true
		case strings.HasPrefix(line, "-A BLANC_GUARD "):
			if name, ok := strings.CutPrefix(line, "-A BLANC_GUARD -o "); ok && !match(strings.TrimSuffix(name, " -j RETURN")) {
				return guardView{}, errGuardRules
			}
			v.rules = append(v.rules, line)
		case strings.Contains(line+" ", guardTarget+" ") || strings.Contains(line+" ", " -g BLANC_GUARD "):
			name, value, ok := strings.Cut(strings.TrimPrefix(line, "-A FORWARD -i "), guardMatch)
			mark := guardMark(strings.TrimSuffix(value, guardTarget))
			if !ok || !match(name) || !validGuardMark(mark) || line != "-A FORWARD -i "+name+guardMatch+mark+guardTarget {
				return guardView{}, errGuardRules
			}
			v.marks = append(v.marks, mark)
			if !forward {
				v.first = true
			}
		}
		if strings.HasPrefix(line, "-A FORWARD ") {
			forward = true
		}
	}
	if !policy || !v.chain && len(v.marks)+len(v.rules) > 0 {
		return guardView{}, errGuardRules
	}
	// A firewall rebuild can remove the hook. Refuse an unrelated chain
	// with the same name if there is no matching reference to identify it.
	if v.chain && len(v.marks) == 0 {
		own := f.rules(v.bridge)
		for _, rule := range v.rules {
			if !slices.Contains(own, rule) {
				return guardView{}, errGuardRules
			}
		}
	}
	return v, nil
}

// One --noflush commit per family replaces our chain and moves the jump
// ahead of ESTABLISHED without ever exposing an empty chain to live traffic.
func (v guardView) restore(f guardFamily, mark string) string {
	lines := []string{"*filter"}
	if mark != "" {
		lines = append(lines, ":BLANC_GUARD - [0:0]")
		lines = append(lines, f.rules(v.bridge)...)
	}
	for _, old := range v.marks {
		lines = append(lines, "-D FORWARD -i "+v.bridge+guardMatch+old+guardTarget)
	}
	if mark == "" {
		lines = append(lines, "-F BLANC_GUARD", "-X BLANC_GUARD")
	} else {
		lines = append(lines, "-I FORWARD 1 -i "+v.bridge+guardMatch+mark+guardTarget)
	}
	return strings.Join(lines, "\n") + "\nCOMMIT\n"
}

type GuardStatus struct {
	bootMismatch bool   // Computed with both markers under lock, independent of runtime errors.
	BootEnabled  bool   `json:"bootEnabled,omitempty"`
	BootActive   bool   `json:"bootActive,omitempty"`
	BootError    string `json:"bootError,omitempty"`
	Enabled      bool   `json:"enabled"`
	Active       bool   `json:"active"`
	Error        string `json:"error,omitempty"`
}

type Guard struct {
	dir, sysNet, xkeen string
	run                func(stdin, name string, args ...string) (string, error)
	transport          http.RoundTripper
}

func guardExec(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	// Keenetic's native CLI cannot initialize with Entware's boot-time
	// LD_LIBRARY_PATH. Isolate this child; /opt utilities keep their environment.
	if name == "/bin/ndmc" {
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "LANG=UTF-8", "SHELL=/bin/sh", "TERM=linux"}
	}
	return cmd
}

// Bound output while reading it. A truncated policy, configuration or
// firewall snapshot must never be interpreted as a complete one.
type guardOutput struct {
	text  strings.Builder
	limit int
}

func (out *guardOutput) Write(data []byte) (int, error) {
	if len(data) > out.limit-out.text.Len() {
		return 0, io.ErrShortBuffer
	}
	return out.text.Write(data)
}

func newGuard() *Guard {
	return &Guard{
		dir:       "/opt/etc/blanc-xkeen",
		sysNet:    "/sys/class/net",
		xkeen:     "/opt/etc/init.d/S05xkeen",
		transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		run: func(stdin, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cmd := guardExec(ctx, name, args...)
			cmd.Stdin = strings.NewReader(stdin)
			out := guardOutput{limit: 4 << 20}
			switch {
			case name == "/bin/ndmc":
				out.limit = 1 << 20
			case name == "/opt/sbin/ip" && slices.Equal(args, []string{"-o", "-4", "addr", "show"}):
				out.limit = 256 << 10
			}
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				return "", err
			}
			return out.text.String(), nil
		},
	}
}

var (
	errGuardState    = errors.New("Не удалось прочитать или сохранить состояние защиты.")
	errGuardDamaged  = errors.New("Повреждено состояние защиты. Повторно включите или отключите её.")
	errGuardBusy     = errors.New("Защита занята. Повторите проверку.")
	errGuardRCI      = errors.New("Роутер не подтвердил текущую политику Xkeen. Повторите проверку.")
	errGuardPolicy   = errPolicyBinding
	errGuardSets     = errors.New("Не удалось подготовить IP-исключения XKeen.")
	errGuardOrphan   = errors.New("Обнаружены правила без сохранённого состояния. Повторно отключите или включите защиту.")
	errGuardConflict = errors.New("Не удалось подтвердить принадлежность цепочки BLANC_GUARD.")
)

// Lock the stable directory inode, not guard.enabled, which is replaced
// atomically. The web process, init and firewall hook use the same lock.
func (g *Guard) locked(fn func() error) error {
	dir, err := os.OpenFile(g.dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errGuardState
	}
	defer dir.Close()
	if lockStateDir(dir, syscall.LOCK_EX) != nil {
		return errGuardBusy
	}
	return fn()
}

// A dashboard snapshot and a backup can overlap. Wait only for contention
// and preserve the syscall error so the caller can distinguish a timeout.
func lockStateDir(dir *os.File, mode int) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := syscall.Flock(int(dir.Fd()), mode|syscall.LOCK_NB)
		if err != syscall.EWOULDBLOCK || time.Now().After(deadline) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A nil view is unreadable or unsafe to change. Keep the other family
// available for repair even when one of the firewall tools is down.
type guardTables [2]*guardView

func (v guardView) owned(f guardFamily, saved guardBinding) bool {
	if v.empty() {
		return true
	}
	exact := slices.Equal(v.rules, f.rules(v.bridge))
	if saved.Mark == "" {
		return exact
	}
	for _, mark := range v.marks {
		// The pending mark identifies only an intact, partially rotated family.
		if mark != saved.Mark && !(exact && saved.allows(mark)) {
			return false
		}
	}
	return true
}

func (g *Guard) tables(saved guardBinding) (guardTables, error) {
	var tables guardTables
	var failure error
	var orphanMark string
	for i, f := range guardFamilies {
		text, err := g.run("", f.bin, "-w", "-t", "filter", "-S")
		if err != nil {
			if failure == nil {
				failure = errGuardRules
			}
			continue
		}
		view, err := f.parse(text, saved.Bridge)
		if err != nil || !view.owned(f, saved) {
			failure = errGuardConflict
			continue
		}
		if i == 1 && tables[0] != nil && !tables[0].empty() && !view.empty() && tables[0].bridge != view.bridge {
			return guardTables{}, errGuardConflict
		}
		if saved.Mark == "" {
			for _, mark := range view.marks {
				if orphanMark != "" && orphanMark != mark {
					return guardTables{}, errGuardConflict
				}
				orphanMark = mark
			}
		}
		tables[i] = &view
	}
	return tables, failure
}

func (v guardView) matches(f guardFamily, mark string) bool {
	if mark == "" {
		return v.empty()
	}
	return v.active(f, mark)
}

func (t guardTables) matches(mark string) bool {
	for i, f := range guardFamilies {
		if t[i] == nil || !t[i].matches(f, mark) {
			return false
		}
	}
	return true
}

func (g *Guard) Status() GuardStatus {
	st, _ := g.status(false)
	return st
}

// Snapshot is for the authenticated dashboard. Its current profile must be
// passed back to SetFor or SetBootFor on the server after revision validation.
func (g *Guard) Snapshot() (GuardStatus, routerProfile) { return g.status(true) }

func (g *Guard) status(profile bool) (st GuardStatus, p routerProfile) {
	err := g.locked(func() error {
		enabled, saved, err := g.saved()
		boot, owner, bootErr := g.savedBoot()
		st.Enabled, st.BootEnabled = enabled, boot
		var lines []string
		var lookup error
		if profile || enabled || boot {
			p, lines, lookup = g.discovery().profile(context.Background(), profile || boot)
		}
		if boot {
			// Repair can restore missing rules only for the exact owner that
			// setBoot will accept, including the saved regular guard.
			st.bootMismatch = !enabled || err != nil || bootErr != nil || lookup != nil ||
				!saved.matches(p, true) || !owner.matches(p)
			defer func() { g.bootStatus(&st, owner, bootErr, p, lines) }()
		} else if profile && lookup == nil {
			// The live policy can already deny this channel independently of
			// the panel. Never offer to adopt an unowned restriction.
			permission, e := findPolicyPermission(lines, p.Policy, p.PolicyName)
			st.bootMismatch = e != nil || permission.locked
		}
		if err != nil {
			return err
		}
		tables, err := g.tables(saved)
		if err != nil {
			return err
		}
		if !enabled {
			if tables.matches("") {
				return nil
			}
			if !profile && !boot {
				p, _, _ = g.discovery().profile(context.Background(), false)
			}
			st.Active = p.Mark != "" && tables.matches(p.Mark) && tables[0].bridge == p.Bridge
			return errGuardOrphan
		}
		if p.Mark == "" {
			return lookup
		}
		if !saved.matches(p, false) {
			return errGuardBinding
		}
		if saved.Mark != p.Mark || saved.Pending != "" || !tables.matches(p.Mark) {
			return errGuardRules
		}
		st.Active = true
		return nil
	})
	if err != nil {
		st.Error = err.Error()
	}
	return st, p
}

func (g *Guard) prepareSets(f guardFamily) error {
	for _, name := range []string{"geo_exclude", "geo_override", "user_exclude", "ext_exclude"} {
		kind := "hash:net"
		if name == "ext_exclude" {
			kind = "hash:ip"
		}
		if _, err := g.run("", "/opt/sbin/ipset", "create", name+f.suffix, kind, "family", "inet"+f.suffix, "-exist"); err != nil {
			return errGuardSets
		}
	}
	return nil
}

func (g *Guard) unchanged(p routerProfile) bool {
	live, _, _ := g.discovery().profile(context.Background(), p.WAN != "" || p.WANError != "")
	return live == p
}

func (g *Guard) reconcile(saved guardBinding, p routerProfile) (guardBinding, error) {
	if saved.Mark == "" {
		saved.Bridge = p.Bridge
	}
	current, err := g.tables(saved)
	// Do not repair across a conflicting identity. A temporary failure of
	// one utility need not prevent repair of the other already-owned family.
	if err != nil && (err == errGuardConflict || saved.Mark != p.Mark || saved.legacy()) {
		return saved, err
	}
	if saved.Mark == "" {
		for _, v := range current {
			for _, mark := range v.marks {
				if mark != p.Mark {
					return saved, errGuardConflict
				}
			}
		}
	}
	if (saved != p.guardBinding() || !current.matches(p.Mark)) && !g.unchanged(p) {
		return saved, errGuardChanged
	}
	var intent guardBinding
	switch {
	case saved.Mark == "" || saved.legacy():
		intent = p.guardBinding()
	case saved.Mark != p.Mark:
		intent = saved
		intent.Pending = p.Mark
	default:
		intent = saved
	}
	if intent != saved {
		if err := g.save(intent); err != nil {
			return saved, err
		}
	}
	return intent, g.update(current, intent, p.Mark)
}

func (g *Guard) update(current guardTables, saved guardBinding, mark string) error {
	return g.repair(current, saved, [2]string{mark, mark})
}

// An empty target skips that family during rollback. Never remove rules here.
func (g *Guard) repair(current guardTables, saved guardBinding, targets [2]string) error {
	var scripts [2]string
	var failure error
	for i, f := range guardFamilies {
		mark := targets[i]
		if mark == "" {
			continue
		}
		if current[i] == nil {
			failure = errGuardRules
			continue
		}
		if current[i].active(f, mark) {
			continue
		}
		if err := g.prepareSets(f); err != nil {
			failure = err
			continue
		}
		script := current[i].restore(f, mark)
		if _, err := g.run(script, f.bin+"-restore", "--test", "--noflush"); err != nil {
			failure = errGuardRules
			continue
		}
		scripts[i] = script
	}
	// Always attempt every independently validated family.
	for i, f := range guardFamilies {
		if scripts[i] != "" {
			if _, err := g.run(scripts[i], f.bin+"-restore", "--noflush"); err != nil {
				failure = errGuardRules
			}
		}
	}
	if scripts == [2]string{} {
		return failure
	}
	actual, _ := g.tables(saved)
	if failure != nil {
		return failure
	}
	for i, f := range guardFamilies {
		if targets[i] != "" && (actual[i] == nil || !actual[i].active(f, targets[i])) {
			return errGuardRules
		}
	}
	return nil
}

// During early boot only the filter can be restored offline. Never infer a
// target from another interface, a bare legacy mark or a foreign live jump.
func (g *Guard) restoreWithoutRCI(saved guardBinding, partial routerProfile) error {
	d := g.discovery()
	if !saved.valid() {
		return errGuardRCI
	}
	name, err := xkeenPolicyName(d.xkeen)
	if err != nil || !strings.EqualFold(name, saved.PolicyName) {
		return errGuardBinding
	}
	var confirmed string
	if partial.Address == "" {
		// A failed interface query does not imply that policy data is
		// unavailable. Contradictory evidence must stop offline recovery.
		policy := routerProfile{Bridge: saved.Bridge}
		if e := d.policy(context.Background(), &policy); e == nil {
			confirmed = policy.Mark
			if !saved.samePolicy(policy.identity()) || !saved.allows(policy.Mark) {
				return errGuardBinding
			}
		} else if !errors.Is(e, errRCIUnavailable) {
			return e
		}

		bridge, err := d.linuxBridge(routerProfile{Address: saved.Address, Prefix: saved.Prefix})
		if err != nil || bridge != saved.Bridge {
			return errGuardBinding
		}
	} else if partial.Bridge != saved.Bridge || partial.Address != saved.Address || partial.Prefix != saved.Prefix {
		return errGuardBinding
	}
	current, err := g.tables(saved)
	if err == errGuardConflict {
		return err
	}
	live := confirmed
	for i, f := range guardFamilies {
		v := current[i]
		if v == nil || len(v.marks) != 1 || !v.active(f, v.marks[0]) {
			continue
		}
		if live != "" && live != v.marks[0] {
			return errGuardRCI
		}
		live = v.marks[0]
	}
	if live == "" {
		if saved.Pending != "" {
			return errGuardRCI
		}
		live = saved.Mark
	}
	if err := g.update(current, saved, live); err != nil {
		return err
	}
	return errGuardRCI
}

// Keep 1.4.4 markers intact until both layers can be verified. A bare
// mark needs the original boot marker and a live, matching provider.
func (g *Guard) preserveBootFilter(saved guardBinding, owner bootBinding, p routerProfile) error {
	if !saved.legacy() {
		_, err := g.reconcile(saved, p)
		return err
	}
	if owner.Pending != "" || !owner.matches(p) {
		return errBootBinding
	}
	current, err := g.tables(saved)
	if err != nil || current.matches(saved.Mark) {
		return err
	}
	if !g.unchanged(p) {
		return errGuardChanged
	}
	if ok, live, err := g.saved(); err != nil || !ok || live != saved {
		return errGuardBinding
	}
	if data, _, err := readMarker(g.bootPath()); err != nil || string(data) != "Policy0 PPPoE0\n" {
		return errBootBinding
	}
	return g.update(current, saved, saved.Mark)
}

func (g *Guard) Ensure() error          { return g.set(true, true, nil) }
func (g *Guard) Set(enabled bool) error { return g.set(enabled, false, nil) }

// Config validation must not rotate a mark or repair rules for a profile
// that changed after confirmation. The ordinary startup Ensure stays unpinned.
func (g *Guard) EnsureFor(expected routerProfile) error {
	return g.set(true, true, &expected)
}

func (g *Guard) SetFor(enabled bool, expected routerProfile) error {
	return g.set(enabled, false, &expected)
}

func (g *Guard) set(enabled, ensure bool, expected *routerProfile) error {
	return g.locked(func() error {
		present, saved, err := g.saved()
		if err != nil && (ensure || err != errGuardDamaged) {
			return err
		}
		boot, owner, e := g.savedBoot()
		if e != nil {
			return e
		}
		if boot && !enabled {
			return errBootFirst
		}
		if boot && (!present || err != nil) {
			return errBootNeedsGuard
		}
		if boot && !saved.legacy() && !owner.samePolicy(saved.policyIdentity) {
			return errBootBinding
		}
		if ensure && !present {
			return nil
		}
		if !enabled && expected == nil {
			return g.disable(present, saved, expected)
		}
		p, lines, lookup := g.discovery().profile(context.Background(), boot || expected != nil)
		if expected != nil && p != *expected {
			return errGuardChanged
		}
		if !enabled {
			return g.disable(present, saved, expected)
		}
		if p.Mark == "" {
			if ensure && errors.Is(lookup, errRCIUnavailable) {
				return g.restoreWithoutRCI(saved, p)
			}
			return lookup
		}
		if err == errGuardDamaged {
			// Explicit recovery of a regular file is safe only when both
			// complete live families already match this exact proven target.
			tables, e := g.tables(guardBinding{policyIdentity: policyIdentity{Bridge: p.Bridge}})
			if e != nil || !tables.matches(p.Mark) {
				return err
			}
			return g.save(p.guardBinding())
		}
		if present && !saved.matches(p, !ensure) {
			return errGuardBinding
		}
		if boot {
			if !owner.samePolicy(p.identity()) || p.WAN != "" && owner.WAN != p.WAN {
				return errBootBinding
			}
			if lookup != nil && lines != nil {
				perm, e := findPolicyPermission(lines, p.Policy, p.PolicyName)
				if e != nil || perm.wan != owner.WAN {
					return errBootBinding
				}
			}
			var bootErr error
			if lookup != nil || owner.Pending != "" {
				bootErr = errBootBinding
			}
			if lookup == nil {
				a, b, e := g.configs(p, lines)
				switch {
				case e == errBootState:
					bootErr = e
				case e != nil:
					return e
				case owner.Pending == "" && (!a.locked || !b.locked):
					bootErr = errBootSave
				}
			}
			if bootErr != nil {
				// Preserve the filter on provider trouble. No mark rotation,
				// native permission change or direct rules without full proof.
				if ensure && saved.allows(p.Mark) {
					if err := g.preserveBootFilter(saved, owner, p); err != nil {
						return err
					}
				}
				return bootErr
			}
		}
		return g.ensureLayers(saved, p, boot)
	})
}

func (g *Guard) disable(present bool, saved guardBinding, expected *routerProfile) error {
	before, err := g.tables(saved)
	if err != nil {
		return err
	}
	// Validate both removals before changing either family.
	var scripts [2]string
	for i, f := range guardFamilies {
		if before[i].empty() {
			continue
		}
		if saved.Bridge == "" {
			saved.Bridge = before[i].bridge
		}
		scripts[i] = before[i].restore(f, "")
		if _, err := g.run(scripts[i], f.bin+"-restore", "--test", "--noflush"); err != nil {
			return errGuardRules
		}
	}
	if expected != nil && !g.unchanged(*expected) {
		return errGuardChanged
	}
	var rollback [2]string
	for i, f := range guardFamilies {
		if scripts[i] == "" {
			continue
		}
		// A partial rotation can leave different marks. Record each before
		// attempting its commit, since a timeout can hide a successful commit.
		rollback[i] = saved.Mark
		if len(before[i].marks) == 1 {
			rollback[i] = before[i].marks[0]
		}
		if _, runErr := g.run(scripts[i], f.bin+"-restore", "--noflush"); runErr != nil {
			err = errGuardRules
			break
		}
	}
	if err == nil && scripts != [2]string{} {
		if actual, verifyErr := g.tables(guardBinding{}); verifyErr != nil || !actual.matches("") {
			err = errGuardRules
		}
	}
	if err == nil && present && os.Remove(g.path()) != nil {
		err = errGuardState
	}
	if err != nil && rollback != [2]string{} {
		current, _ := g.tables(saved)
		if restoreErr := g.repair(current, saved, rollback); restoreErr != nil {
			return restoreErr
		}
	}
	return err
}

func guardCommand(args []string) int {
	return newGuard().command(args, os.Stdout, os.Stderr)
}

func (g *Guard) command(args []string, out, stderr io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	var err error
	switch args[0] {
	case "boot-on", "boot-off":
		err = g.SetBoot(args[0] == "boot-on")
	case "ensure":
		err = g.Ensure()
	case "on", "off":
		err = g.Set(args[0] == "on")
	case "status":
		st := g.Status()
		if json.NewEncoder(out).Encode(st) != nil || st.Error != "" || st.BootError != "" {
			return 1
		}
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
