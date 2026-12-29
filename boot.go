package main

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// This installation owns exactly one permission in the user's Policy0.
// Neither the web client nor the marker supplies a shell command or interface.
const (
	bootPermit = "permit global PPPoE0"
	bootDeny   = "no permit global PPPoE0"
	bootMarker = "Policy0 PPPoE0\n"
)

var (
	errBootConfig     = errors.New("Не удалось подтвердить настройки Policy0 (Xkeen) и PPPoE0. Проверьте настройки Keenetic.")
	errBootDirty      = errors.New("Есть другие изменения KeeneticOS. Сохраните их или отмените в настройках роутера и повторите действие.")
	errBootState      = errors.New("Не удалось проверить состояние защиты при загрузке.")
	errBootSave       = errors.New("KeeneticOS не подтвердила сохранение. Проверьте политику Xkeen и повторите действие.")
	errBootRoute      = errors.New("Не подтверждена блокировка маршрута через провайдера для политики Xkeen.")
	errBootDirect     = errors.New("Не удалось подтвердить прямые IP-исключения. Восстановите защиту.")
	errBootFirst      = errors.New("Сначала отключите защиту при загрузке. Основной Kill Switch остаётся включён.")
	errBootNeedsGuard = errors.New("Сначала включите или восстановите основной Kill Switch.")
)

type bootConfig struct {
	locked bool
	rest   [32]byte
}

func parseBootConfig(data string) (bootConfig, error) {
	// ndmc adds terminal erasure codes and a volatile header. Hash the rest
	// without retaining credentials. Refuse extra routes and automatic WANs.
	data = strings.ReplaceAll(strings.ReplaceAll(data, "\x1b[K", ""), "\r", "")
	lines := strings.Split(strings.TrimSpace(data), "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], "! $$$ ") {
		lines = lines[1:]
	}
	if len(lines) < 5 || lines[len(lines)-1] != "!" {
		return bootConfig{}, errBootConfig
	}
	var cfg bootConfig
	found := false
	for i, line := range lines {
		if line != "ip policy Policy0" {
			continue
		}
		if found || i+3 >= len(lines) || !strings.EqualFold(strings.TrimSpace(lines[i+1]), "description Xkeen") || lines[i+3] != "!" {
			return bootConfig{}, errBootConfig
		}
		found = true
		switch strings.TrimSpace(lines[i+2]) {
		case bootDeny:
			cfg.locked = true
		case bootPermit:
		default:
			return bootConfig{}, errBootConfig
		}
		lines[i+2] = "<managed permission>"
	}
	if !found {
		return bootConfig{}, errBootConfig
	}
	cfg.rest = sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return cfg, nil
}
func (g *Guard) ndm(command string) (string, error) {
	text, err := g.run("", "/bin/ndmc", "-c", command)
	if err != nil || strings.Contains(text, "Command::Base error[") || strings.Contains(text, "Network::PolicyTable error[") {
		return "", errBootConfig
	}
	return text, nil
}
func (g *Guard) configSnapshot(command string) (bootConfig, error) {
	s, err := g.ndm(command)
	if err != nil {
		return bootConfig{}, err
	}
	return parseBootConfig(s)
}
func (g *Guard) bootConfigs() (bootConfig, bootConfig, error) {
	a, err := g.configSnapshot("show running-config")
	if err != nil {
		return a, bootConfig{}, err
	}
	b, err := g.configSnapshot("more startup-config")
	return a, b, err
}
func (g *Guard) writePermission(locked bool) error {
	action := bootPermit
	if locked {
		action = bootDeny
	}
	_, err := g.ndm("ip policy Policy0 " + action)
	return err
}
func (g *Guard) changeBootPolicy(enable bool, check func() error) (ret error) {
	before, stored, err := g.bootConfigs()
	if err != nil {
		return err
	}
	if before.rest != stored.rest {
		return errBootDirty
	}
	if before.locked == enable && stored.locked == enable {
		return check()
	}
	if before.locked != enable {
		// If a validation fails, undo our own line only. Never copy a saved
		// configuration over other changes or roll back an acknowledged save.
		defer func() {
			if ret == nil {
				return
			}
			cur, boot, e := g.bootConfigs()
			if e == nil && boot == stored && cur.locked == enable {
				if g.writePermission(before.locked) != nil {
					ret = errBootSave
				}
			}
		}()
		if err = g.writePermission(enable); err != nil {
			return err
		}
	}
	if err = check(); err != nil {
		return err
	}
	next, flash, err := g.bootConfigs()
	if err != nil {
		return err
	}
	if next.rest != before.rest || flash != stored {
		return errBootDirty
	}
	if next.locked != enable {
		return errBootConfig
	}
	if next == flash {
		return nil
	}
	if _, err = g.ndm("copy running-config startup-config"); err != nil {
		return errBootSave
	}
	for range 8 {
		a, b, e := g.bootConfigs()
		if e == nil && a == next && b == next {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errBootSave
}

func (g *Guard) bootPath() string { return filepath.Join(g.dir, "boot.enabled") }
func (g *Guard) bootOwned() (bool, error) {
	info, e := os.Lstat(g.bootPath())
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(bootMarker)) {
		return true, errBootState
	}
	data, e := os.ReadFile(g.bootPath())
	if e != nil || string(data) != bootMarker {
		return true, errBootState
	}
	return true, nil
}

// A route lookup that misses must terminate at the immediately following
// blackhole, instead of falling through to the main table.
func (g *Guard) checkBootRoutes(mark string) error {
	for _, family := range []string{"-4", "-6"} {
		out, err := g.run("", "/opt/sbin/ip", family, "rule", "show")
		if err != nil {
			return errBootRoute
		}
		rules := strings.Split(strings.TrimSpace(out), "\n")
		ok := false
		for i, rule := range rules {
			fields := strings.Fields(rule)
			if len(fields) < 5 || fields[4] != "0x"+mark {
				continue
			}
			if i+1 >= len(rules) || !slices.Equal(fields[1:], []string{"from", "all", "fwmark", "0x" + mark, "lookup", "4096"}) {
				return errBootRoute
			}
			next := strings.Fields(rules[i+1])
			ok = len(next) == 6 && slices.Equal(next[1:], []string{"from", "all", "fwmark", "0x" + mark, "blackhole"})
			break
		}
		if !ok {
			return errBootRoute
		}
		routes, err := g.run("", "/opt/sbin/ip", family, "route", "show", "table", "4096")
		if err != nil {
			return errBootRoute
		}
		for line := range strings.SplitSeq(routes, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			if f[0] == "default" || f[0] == "0.0.0.0/0" || f[0] == "::/0" || slices.Contains(f, "via") {
				return errBootRoute
			}
		}
	}
	return nil
}

func (f guardFamily) directMatches() []string {
	s := f.suffix
	return []string{
		"-m set --match-set geo_exclude" + s + " dst -m set ! --match-set geo_override" + s + " dst",
		"-m set --match-set user_exclude" + s + " src",
		"-m set --match-set user_exclude" + s + " dst",
		"-m set --match-set ext_exclude" + s + " dst",
	}
}

// Only the packet mark changes. The connection still belongs to Xkeen
// and goes through BLANC_GUARD. Ask Keenetic to use PPE for new direct
// connections so FastNAT does not reuse the blocked policy route.
func (f guardFamily) directRules(mark string) []string {
	exceptions := f.directMatches()
	policy := "-m connmark --mark 0x" + mark
	var rules []string
	for _, match := range exceptions {
		rules = append(rules, "-A PREROUTING -i br0 "+policy+" -m mark --mark 0x"+mark+" "+match+" -m comment --comment BLANC_DIRECT -j MARK --set-xmark 0x0/0xffffffff")
	}
	for _, match := range exceptions {
		rules = append(rules, "-A PREROUTING -i br0 "+policy+" -m mark --mark 0x0 -m conntrack --ctstate NEW --ctdir ORIGINAL "+match+" -m comment --comment BLANC_DIRECT_PPE -j PPE")
	}
	return rules
}

// Recognize only the exact retired 1.4.1 rule for atomic removal on upgrade.
func (f guardFamily) legacyDirect(mark, line string) bool {
	for _, match := range f.directMatches() {
		if line == "-A POSTROUTING -m connmark --mark 0x"+mark+" -m mark --mark 0x0 -m conntrack --ctdir ORIGINAL "+match+" -m comment --comment BLANC_DIRECT_CT -j CONNMARK --set-xmark 0x0/0xffffffff" {
			return true
		}
	}
	return false
}

func (f guardFamily) directSnapshot(table string) ([]string, error) {
	var own []string
	hotspot := false
	for line := range strings.SplitSeq(table, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-A PREROUTING -j _NDM_HOTSPOT_") {
			hotspot = true
		}
		if !strings.Contains(line, "BLANC_DIRECT") {
			continue
		}
		_, tail, found := strings.Cut(line, " -m connmark --mark 0x")
		if !found {
			return nil, errBootDirect
		}
		raw, _, _ := strings.Cut(tail, " ")
		mark := guardMark(raw)
		if mark == "" || (!slices.Contains(f.directRules(mark), line) && !f.legacyDirect(mark, line)) {
			return nil, errBootDirect
		}
		own = append(own, line)
	}
	if !hotspot {
		return own, errBootDirect
	}
	return own, nil
}

func (g *Guard) direct(mark string, repair bool) error {
	for _, f := range guardFamilies {
		read := func() ([]string, error) {
			table, err := g.run("", f.bin, "-w", "-t", "mangle", "-S")
			if err != nil {
				return nil, errBootDirect
			}
			return f.directSnapshot(table)
		}
		existing, err := read()
		if err != nil {
			return err
		}
		var desired []string
		if mark != "" {
			desired = f.directRules(mark)
		}
		if slices.Equal(existing, desired) {
			continue
		}
		if !repair {
			return errBootDirect
		}
		lines := []string{"*mangle"}
		for _, line := range existing {
			lines = append(lines, "-D "+strings.TrimPrefix(line, "-A "))
		}
		lines = append(lines, desired...)
		script := strings.Join(lines, "\n") + "\nCOMMIT\n"
		if _, err := g.run(script, f.bin+"-restore", "--test", "--noflush"); err != nil {
			return errBootDirect
		}
		if _, err := g.run(script, f.bin+"-restore", "--noflush"); err != nil {
			return errBootDirect
		}
		actual, err := read()
		if err != nil || !slices.Equal(actual, desired) {
			return errBootDirect
		}
	}
	return nil
}

func (g *Guard) bootStatus(st *GuardStatus, mark string) {
	owned, err := g.bootOwned()
	st.BootEnabled = owned
	if err == nil && !owned {
		return
	}
	if err == nil {
		a, b, e := g.bootConfigs()
		switch {
		case e != nil:
			err = e
		case !a.locked || !b.locked:
			err = errBootSave
		case !st.Active || mark == "":
			err = errBootNeedsGuard
		default:
			if err = g.checkBootRoutes(mark); err == nil {
				err = g.bootRuntime(mark, false)
			}
		}
	}
	if err != nil {
		st.BootError = err.Error()
		return
	}
	st.BootActive = true
}

func (g *Guard) SetBoot(enable bool) error {
	return g.locked(func() error {
		enabled, mark, e := g.saved()
		if e != nil || !enabled {
			return errBootNeedsGuard
		}
		owned, e := g.bootOwned()
		if e != nil {
			return e
		}
		if !owned && !enable {
			return nil
		}
		if e = g.enable(mark); e != nil {
			return e
		}
		_, mark, e = g.saved()
		if e != nil {
			return e
		}
		a, b, e := g.bootConfigs()
		if e != nil {
			return e
		}
		if a.rest != b.rest {
			return errBootDirty
		}
		if !owned && (a.locked || b.locked) {
			return errBootConfig
		}
		if enable {
			if !owned {
				if e = atomicWrite(g.bootPath(), []byte(bootMarker), 0600); e != nil {
					return errBootState
				}
			}
			if e = g.bootRuntime(mark, true); e != nil {
				return e
			}
		}
		check := func() error {
			// A hot change to the policy may rebuild netfilter and routing tables.
			var last error
			for range 6 {
				last = g.enable(mark)
				if last == nil && enable {
					last = g.bootRuntime(mark, true)
				}
				if last == nil && enable {
					last = g.checkBootRoutes(mark)
				}
				if last == nil {
					return nil
				}
				time.Sleep(160 * time.Millisecond)
			}
			return last
		}
		if e = g.changeBootPolicy(enable, check); e != nil {
			return e
		}
		if !enable {
			if e = g.bootRuntime("", true); e != nil {
				return e
			}
			if os.Remove(g.bootPath()) != nil {
				return errBootState
			}
		}
		return nil
	})
}

func (g *Guard) ensureLayers(saved string) error {
	if err := g.enable(saved); err != nil {
		return err
	}
	owned, err := g.bootOwned()
	if err != nil || !owned {
		return err
	}
	_, mark, err := g.saved()
	if err != nil {
		return err
	}
	return g.bootRuntime(mark, true)
}

// S05xkeen rebuilds table 111 only if its source policy has a default WAN.
// This lower-priority route is local-only, independent of the XKeen cleanup.
// Only packets already marked by TPROXY and received on br0 can match.
var errBootLocal = errors.New("Не удалось подтвердить локальный маршрут UDP для XKeen.")

func (g *Guard) localProxyRoute(family string, want, repair bool) error {
	ip := func(args ...string) (string, error) {
		return g.run("", "/opt/sbin/ip", append([]string{family}, args...)...)
	}
	table, e := ip("route", "show", "table", "43111")
	if e != nil {
		return errBootLocal
	}
	t := strings.Fields(table)
	if len(t) > 0 && !slices.Equal(t, strings.Fields("local default dev lo proto 199 scope host")) && !slices.Equal(t, strings.Fields("local default dev lo proto 199 metric 1024 pref medium")) {
		return errBootLocal
	}
	rules, e := ip("rule", "show")
	if e != nil {
		return errBootLocal
	}
	found := false
	for line := range strings.SplitSeq(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "110:" && !slices.Contains(fields, "43111") {
			continue
		}
		if found || strings.Join(fields, " ") != "110: from all fwmark 0x111 iif br0 lookup 43111" {
			return errBootLocal
		}
		found = true
	}
	if want == found && want == (len(t) > 0) {
		return nil
	}
	if !repair {
		return errBootLocal
	}
	if want {
		if len(t) == 0 {
			if _, err := ip("route", "add", "local", "default", "dev", "lo", "table", "43111", "proto", "199"); err != nil {
				return errBootLocal
			}
		}
		if !found {
			if _, err := ip("rule", "add", "pref", "110", "iif", "br0", "fwmark", "0x111", "lookup", "43111"); err != nil {
				return errBootLocal
			}
		}
	} else {
		// Do not strand UDP after disabling native mode until XKeen recreates
		// its own local route. This fallback lives in RAM and has no WAN path.
		primary, err := ip("route", "show", "table", "111")
		if err != nil {
			return errBootLocal
		}
		if !strings.Contains(primary, "local default dev lo") || !strings.Contains(rules, "fwmark 0x111 lookup 111") {
			return nil
		}
		if found {
			if _, err := ip("rule", "del", "pref", "110", "iif", "br0", "fwmark", "0x111", "lookup", "43111"); err != nil {
				return errBootLocal
			}
		}
		if len(t) > 0 {
			if _, err := ip("route", "del", "local", "default", "dev", "lo", "table", "43111", "proto", "199"); err != nil {
				return errBootLocal
			}
		}
	}
	return g.localProxyRoute(family, want, false)
}

func (g *Guard) bootRuntime(mark string, repair bool) error {
	if err := g.direct(mark, repair); err != nil {
		return err
	}
	for _, family := range []string{"-4", "-6"} {
		if err := g.localProxyRoute(family, mark != "", repair); err != nil {
			return err
		}
	}
	return nil
}
