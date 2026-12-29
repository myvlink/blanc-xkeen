package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	errBootConfig     = errors.New("Не удалось подтвердить настройки политики XKeen и провайдера. Проверьте настройки Keenetic.")
	errBootDirty      = errors.New("Есть другие изменения KeeneticOS. Сохраните их или отмените в настройках роутера и повторите действие.")
	errBootState      = errors.New("Не удалось проверить состояние защиты при загрузке.")
	errBootSave       = errors.New("KeeneticOS не подтвердила сохранение. Проверьте политику XKeen и повторите действие.")
	errBootRoute      = errors.New("Не подтверждена блокировка маршрута через провайдера для политики XKeen.")
	errBootDirect     = errors.New("Не удалось подтвердить прямые IP-исключения. Восстановите защиту.")
	errBootFirst      = errors.New("Сначала отключите защиту при загрузке. Основной Kill Switch остаётся включён.")
	errBootNeedsGuard = errors.New("Сначала включите или восстановите основной Kill Switch.")
	errBootLocal      = errors.New("Не удалось подтвердить локальный маршрут UDP для XKeen.")
	errBootTPROXY     = errors.New("Для защиты при загрузке нужны таблица 111 и метка 0x111 в S05xkeen.")
)

type bootConfig struct {
	locked bool
	rest   [32]byte
}

func parseBootConfig(lines []string, p routerProfile) (bootConfig, error) {
	perm, err := findPolicyPermission(lines, p.Policy, p.PolicyName)
	if err != nil || perm.wan != p.WAN {
		return bootConfig{}, errBootConfig
	}
	lines[perm.index] = "<managed permission>"
	return bootConfig{perm.locked, sha256.Sum256([]byte(strings.Join(lines, "\n")))}, nil
}

func (g *Guard) ndm(command string) (string, error) {
	text, err := g.run("", "/bin/ndmc", "-c", command)
	if err != nil || strings.Contains(text, "Command::Base error[") || strings.Contains(text, "Network::PolicyTable error[") {
		return "", errBootConfig
	}
	return text, nil
}

func (g *Guard) configs(p routerProfile, running []string) (bootConfig, bootConfig, error) {
	a, err := parseBootConfig(running, p)
	if err != nil {
		return a, bootConfig{}, err
	}
	s, err := g.ndm("more startup-config")
	if err != nil {
		// Unavailable startup data is distinct from a conflicting provider.
		return a, bootConfig{}, errBootState
	}
	b, err := parseBootConfig(policyLines(s), p)
	return a, b, err
}

func (g *Guard) bootLocked(p routerProfile, running []string) bool {
	a, b, err := g.configs(p, running)
	return err == nil && a.locked && b.locked
}

// Neither a previous snapshot nor a marker supplies an ndmc command. Verify
// the complete binding again before changing the permission or saving to flash.
func (g *Guard) bootConfigs(p routerProfile) (bootConfig, bootConfig, error) {
	live, lines, err := g.discovery().profile(context.Background(), true)
	if err != nil || p != live {
		return bootConfig{}, bootConfig{}, errGuardChanged
	}
	ok, saved, err := g.saved()
	if err != nil || !ok || !saved.matches(p, true) || !saved.allows(p.Mark) {
		return bootConfig{}, bootConfig{}, errGuardBinding
	}
	owned, owner, err := g.savedBoot()
	if err != nil || !owned || !owner.matches(p) {
		return bootConfig{}, bootConfig{}, errBootBinding
	}
	return g.configs(p, lines)
}

func (g *Guard) writePermission(p routerProfile, locked bool) error {
	action := "permit global "
	if locked {
		action = "no " + action
	}
	_, err := g.ndm("ip policy " + p.Policy + " " + action + p.WAN)
	return err
}

func (g *Guard) changeBootPolicy(p routerProfile, enable bool, approved [2]bootConfig, check func() error) (ret error) {
	before, stored, err := g.bootConfigs(p)
	if err != nil {
		return err
	}
	if before.rest != stored.rest || approved != [2]bootConfig{before, stored} {
		return errBootDirty
	}
	if enable && !proxySettings(g.xkeen) {
		return errBootTPROXY
	}
	if before.locked == enable && stored.locked == enable {
		return check()
	}
	if before.locked != enable {
		// Undo only our line, only on the same verified target and never
		// after KeeneticOS has already acknowledged the new startup config.
		defer func() {
			if ret == nil {
				return
			}
			cur, boot, e := g.bootConfigs(p)
			if e == nil && boot == stored && cur.locked == enable {
				if g.writePermission(p, before.locked) != nil {
					ret = errBootSave
				}
			}
		}()
		if err = g.writePermission(p, enable); err != nil {
			return err
		}
	}
	if err = check(); err != nil {
		return err
	}
	next, flash, err := g.bootConfigs(p)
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
	if enable && !proxySettings(g.xkeen) {
		return errBootTPROXY
	}
	if _, err = g.ndm("copy running-config startup-config"); err != nil {
		return errBootSave
	}
	for range 8 {
		a, b, e := g.bootConfigs(p)
		if e == nil && a == next && b == next {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errBootSave
}

func rulePriority(field string) (uint64, bool) {
	text, ok := strings.CutSuffix(field, ":")
	n, err := strconv.ParseUint(text, 10, 32)
	return n, ok && err == nil
}

func markValue(value string) (uint64, error) {
	if hex, ok := strings.CutPrefix(value, "0x"); ok {
		return strconv.ParseUint(hex, 16, 32)
	}
	return strconv.ParseUint(value, 10, 32)
}

// Before a protected lookup only the kernel local rule and selectors proven
// disjoint are harmless. Unknown or inverted selectors could match. An
// overlapping rule still needs an exact ownership check by the caller.
func maySelectMark(f []string, target uint64, early bool) bool {
	if slices.Equal(f, []string{"0:", "from", "all", "lookup", "local"}) {
		return false
	}
	if len(f) < 6 || !slices.Equal(f[1:4], []string{"from", "all", "fwmark"}) {
		return early
	}
	switch {
	case len(f) == 6 && f[5] == "blackhole":
	case len(f) == 7 && f[5] == "lookup":
	case len(f) == 9 && f[5] == "iif" && bridgeID.MatchString(f[6]) && f[7] == "lookup":
	default:
		return early
	}
	value, maskText, masked := strings.Cut(f[4], "/")
	mark, err := markValue(value)
	if err != nil {
		return early
	}
	mask := uint64(0xffffffff)
	if masked {
		mask, err = markValue(maskText)
		if err != nil {
			return early
		}
	}
	return target&mask == mark&mask
}

type bootRouteCheck uint8

const (
	verifyBlocking bootRouteCheck = iota
	verifyTransition
	verifyCleanup
)

// Check the exact RCI lookup per address family. Once denied, a miss must
// terminate immediately at the matching blackhole, without a default route.
func checkPolicyRules(out, mark, table string, check bootRouteCheck) error {
	target, err := strconv.ParseUint(mark, 16, 32)
	if err != nil || target == 0 {
		return errBootRoute
	}
	lookup, drop := -1, -1
	var lookupPriority uint64
	for n, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		priority, ok := rulePriority(fields[0])
		if !ok {
			return errBootRoute
		}
		if !maySelectMark(fields, target, check != verifyCleanup && (lookup < 0 || priority <= lookupPriority)) {
			continue
		}
		switch {
		case lookup < 0 && slices.Equal(fields[1:], []string{"from", "all", "fwmark", "0x" + mark, "lookup", table}):
			lookup, lookupPriority = n, priority
		case lookup >= 0 && priority >= lookupPriority && drop < 0 && slices.Equal(fields[1:], []string{"from", "all", "fwmark", "0x" + mark, "blackhole"}):
			drop = n
		default:
			return errBootRoute
		}
	}
	if lookup < 0 || check == verifyBlocking && drop != lookup+1 {
		return errBootRoute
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
func (f guardFamily) directRules(bridge, mark string) []string {
	exceptions := f.directMatches()
	policy := "-m connmark --mark 0x" + mark
	var rules []string
	for _, match := range exceptions {
		rules = append(rules, "-A PREROUTING -i "+bridge+" "+policy+" -m mark --mark 0x"+mark+" "+match+" -m comment --comment BLANC_DIRECT -j MARK --set-xmark 0x0/0xffffffff")
	}
	for _, match := range exceptions {
		rules = append(rules, "-A PREROUTING -i "+bridge+" "+policy+" -m mark --mark 0x0 -m conntrack --ctstate NEW --ctdir ORIGINAL "+match+" -m comment --comment BLANC_DIRECT_PPE -j PPE")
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

func (f guardFamily) directSnapshot(table string, saved guardBinding, needHotspot bool) (own []string, misplaced bool, err error) {
	hotspot := false
	for line := range strings.SplitSeq(table, "\n") {
		line = strings.TrimSpace(line)
		if line == "-A PREROUTING -j _NDM_HOTSPOT_PREROUTING_MANGL" || line == "-A PREROUTING -j _NDM_HOTSPOT_PRERT" {
			hotspot = true
		}
		if !strings.Contains(line, "BLANC_DIRECT") {
			continue
		}
		_, tail, found := strings.Cut(line, " -m connmark --mark 0x")
		if !found {
			return nil, false, errBootDirect
		}
		raw, _, _ := strings.Cut(tail, " ")
		mark := guardMark(raw)
		if !saved.allows(mark) || (!slices.Contains(f.directRules(saved.Bridge, mark), line) && !(saved.Bridge == "br0" && f.legacyDirect(mark, line))) {
			return nil, false, errBootDirect
		}
		// Appending our exact rules again can repair an incorrect order.
		if !hotspot {
			misplaced = true
		}
		own = append(own, line)
	}
	if needHotspot && !hotspot {
		return nil, false, errBootDirect
	}
	return own, misplaced, nil
}

type bootPlan struct {
	mangle [2]string
	local  [2][][]string
}

func (g *Guard) directPlan(saved guardBinding, mark string) ([2]string, error) {
	var scripts [2]string
	for i, f := range guardFamilies {
		table, err := g.run("", f.bin, "-w", "-t", "mangle", "-S")
		if err != nil {
			return scripts, errBootDirect
		}
		existing, misplaced, err := f.directSnapshot(table, saved, mark != "")
		if err != nil {
			return scripts, err
		}
		var desired []string
		if mark != "" {
			desired = f.directRules(saved.Bridge, mark)
		}
		if !misplaced && slices.Equal(existing, desired) {
			continue
		}
		lines := []string{"*mangle"}
		for _, line := range existing {
			lines = append(lines, "-D "+strings.TrimPrefix(line, "-A "))
		}
		lines = append(lines, desired...)
		scripts[i] = strings.Join(lines, "\n") + "\nCOMMIT\n"
	}
	return scripts, nil
}

func (g *Guard) applyDirect(scripts [2]string, test bool) error {
	args := []string{"--noflush"}
	if test {
		args = []string{"--test", "--noflush"}
	}
	for i, script := range scripts {
		if script == "" {
			continue
		}
		if _, err := g.run(script, guardFamilies[i].bin+"-restore", args...); err != nil {
			return errBootDirect
		}
	}
	return nil
}

// Recognize only the connected route formats emitted by KeeneticOS.
func connectedRoute(family string, f []string) bool {
	if len(f) < 5 || f[1] != "dev" || !bridgeID.MatchString(f[2]) {
		return false
	}
	addr, err := netip.ParseAddr(f[0])
	if err != nil {
		prefix, err := netip.ParsePrefix(f[0])
		// A split default or an entire global address block cannot be
		// a supported connected segment, even if duplicated in main.
		if err != nil || prefix.Bits() < 8 || prefix != prefix.Masked() {
			return false
		}
		addr = prefix.Addr()
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr.Is4In6() || addr.Zone() != "" {
		return false
	}
	if family == "-4" {
		if !addr.Is4() || f[3] != "scope" || f[4] != "link" {
			return false
		}
		if len(f) == 5 {
			return true
		}
		if len(f) < 7 || f[5] != "metric" {
			return false
		}
		_, err := strconv.ParseUint(f[6], 10, 32)
		return err == nil && (len(f) == 7 || len(f) == 8 && f[7] == "linkdown")
	}
	return family == "-6" && addr.Is6() && f[3] == "metric" && f[4] == "256" &&
		(len(f) == 7 || len(f) == 8 && f[5] == "linkdown") && slices.Equal(f[len(f)-2:], []string{"pref", "medium"})
}

// An earlier XKeen lookup can bypass our local fallback. Besides its
// loopback default, S05xkeen copies non-default routes from the policy.
// Require one exact connected source per copy. Never replay route text.
func primaryProxyRoute(family, table string) (bool, map[string]bool, error) {
	ready := false
	copies := make(map[string]bool)
	for line := range strings.SplitSeq(table, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		key := strings.Join(f, " ")
		switch key {
		case "local default dev lo", "local default dev lo scope host", "local default dev lo metric 1024 pref medium":
			if ready {
				return false, nil, errBootLocal
			}
			ready = true
		default:
			if copies[key] || len(f) < 7 || !connectedRoute(family, f) {
				return false, nil, errBootLocal
			}
			copies[key] = true
		}
	}
	return ready, copies, nil
}

// Match only directly attached kernel routes. The policy table and its
// copies in table 111 are not independent evidence of a connected network.
func kernelRoute(family string, f []string) bool {
	if len(f) < 9 || f[1] != "dev" || f[3] != "proto" || f[4] != "kernel" {
		return false
	}
	if family == "-4" {
		if f[5] != "scope" || f[6] != "link" || f[7] != "src" {
			return false
		}
		src, err := netip.ParseAddr(f[8])
		if err != nil || !src.Is4() || !src.IsGlobalUnicast() && !src.IsLinkLocalUnicast() {
			return false
		}
		// A PPP peer is a host route and can differ from the local address.
		if subnet, err := netip.ParsePrefix(f[0]); err == nil && subnet.Bits() < 32 && !subnet.Contains(src) {
			return false
		}
		return len(f) == 9 || len(f) == 10 && f[9] == "linkdown"
	}
	return family == "-6" && f[5] == "metric" && f[6] == "256" &&
		(len(f) == 9 || len(f) == 10 && f[7] == "linkdown") && slices.Equal(f[len(f)-2:], []string{"pref", "medium"})
}

// Read the policy once per family. Each non-default entry must match the
// same prefix or peer on the same device in main. Only a transition can
// still have a provider default, never the verified blocked state.
func (g *Guard) checkPolicyRoutes(family, table string, check bootRouteCheck, copies map[string]bool) error {
	routes, err := g.run("", "/opt/sbin/ip", family, "route", "show", "table", table)
	if err != nil {
		return errBootRoute
	}
	wanted := make(map[[2]string]bool)
	for line := range strings.SplitSeq(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || check != verifyBlocking && f[0] == "default" {
			continue
		}
		if !connectedRoute(family, f) {
			return errBootRoute
		}
		key := [2]string{f[0], f[2]}
		if wanted[key] {
			return errBootRoute
		}
		wanted[key] = true
		if len(copies) != 0 {
			delete(copies, strings.Join(f, " "))
		}
	}
	if len(copies) != 0 {
		return errBootLocal
	}
	if len(wanted) == 0 {
		return nil
	}
	main, err := g.run("", "/opt/sbin/ip", family, "route", "show", "table", "main")
	if err != nil {
		return errBootRoute
	}
	for line := range strings.SplitSeq(main, "\n") {
		f := strings.Fields(line)
		if kernelRoute(family, f) {
			delete(wanted, [2]string{f[0], f[2]})
		}
	}
	if len(wanted) != 0 {
		return errBootRoute
	}
	return nil
}

// S05xkeen only recreates its primary table 111 when the policy has a default
// WAN. Our lower-priority fallback is local-only, scoped to Home and 0x111.
func (g *Guard) routePlan(family string, p routerProfile, want bool, check bootRouteCheck) ([][]string, error) {
	ip := func(args ...string) (string, error) {
		return g.run("", "/opt/sbin/ip", append([]string{family}, args...)...)
	}
	table, err := ip("route", "show", "table", "43111")
	if err != nil {
		return nil, errBootLocal
	}
	t := strings.Join(strings.Fields(table), " ")
	if t != "" && t != "local default dev lo proto 199 scope host" && t != "local default dev lo proto 199 metric 1024 pref medium" {
		return nil, errBootLocal
	}
	rules, err := ip("rule", "show")
	if err != nil {
		return nil, errBootLocal
	}
	policyTable := p.Table4
	if family == "-6" {
		policyTable = p.Table6
	}
	if !validPolicyTable(policyTable) {
		return nil, errBootRoute
	}
	tableID := strconv.FormatUint(uint64(policyTable), 10)
	if err := checkPolicyRules(rules, p.Mark, tableID, check); err != nil {
		return nil, err
	}
	bridge := p.Bridge
	found, primaryRule := false, false
	for line := range strings.SplitSeq(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		priority, ok := rulePriority(f[0])
		if !ok {
			return nil, errBootLocal
		}
		if priority < 110 && !primaryRule && slices.Equal(f[1:], []string{"from", "all", "fwmark", "0x111", "lookup", "111"}) {
			primaryRule = true
		} else if priority != 110 && maySelectMark(f, 0x111, check != verifyCleanup && priority < 110) {
			return nil, errBootLocal
		}
		if priority != 110 && !slices.Contains(f, "43111") {
			continue
		}
		if found || strings.Join(f, " ") != "110: from all fwmark 0x111 iif "+bridge+" lookup 43111" {
			return nil, errBootLocal
		}
		found = true
	}
	ready := false
	var copies map[string]bool
	if primaryRule {
		primary, err := ip("route", "show", "table", "111")
		if err != nil {
			return nil, errBootLocal
		}
		ready, copies, err = primaryProxyRoute(family, primary)
		if err != nil && want {
			return nil, err
		}
	}
	if want || len(copies) != 0 {
		if err := g.checkPolicyRoutes(family, tableID, check, copies); err != nil {
			if want {
				return nil, err
			}
			ready = false
		}
	}
	if want == found && want == (t != "") {
		return nil, nil
	}
	var commands [][]string
	if want {
		if t == "" {
			commands = append(commands, []string{family, "route", "add", "local", "default", "dev", "lo", "table", "43111", "proto", "199"})
		}
		if !found {
			commands = append(commands, []string{family, "rule", "add", "pref", "110", "iif", bridge, "fwmark", "0x111", "lookup", "43111"})
		}
	} else {
		// Leave the local-only fallback until XKeen's primary rule and
		// loopback route both exist. It cannot provide a route to a WAN.
		if !ready {
			return nil, nil
		}
		if found {
			commands = append(commands, []string{family, "rule", "del", "pref", "110", "iif", bridge, "fwmark", "0x111", "lookup", "43111"})
		}
		if t != "" {
			commands = append(commands, []string{family, "route", "del", "local", "default", "dev", "lo", "table", "43111", "proto", "199"})
		}
	}
	return commands, nil
}

// Validate ownership for both families, including the reserved local table,
// before committing any direct/PPE or UDP rule.
func (g *Guard) planBoot(saved guardBinding, p routerProfile, enable bool, check bootRouteCheck) (bootPlan, error) {
	var plan bootPlan
	var mark string
	if enable {
		if !proxySettings(g.xkeen) {
			return plan, errBootTPROXY
		}
		mark = p.Mark
	}
	var err error
	plan.mangle, err = g.directPlan(saved, mark)
	if err != nil {
		return plan, err
	}
	for i, family := range []string{"-4", "-6"} {
		plan.local[i], err = g.routePlan(family, p, enable, check)
		if err != nil {
			return plan, err
		}
	}
	return plan, nil
}

func (plan bootPlan) verify() error {
	if plan.mangle != [2]string{} {
		return errBootDirect
	}
	if len(plan.local[0])+len(plan.local[1]) > 0 {
		return errBootLocal
	}
	return nil
}

func (g *Guard) bootRuntime(saved guardBinding, p routerProfile, enable, repair bool, check bootRouteCheck) error {
	plan, err := g.planBoot(saved, p, enable, check)
	if err != nil {
		return err
	}
	if !repair || plan.verify() == nil {
		return plan.verify()
	}
	if err = g.applyDirect(plan.mangle, true); err != nil {
		return err
	}
	if err = g.applyDirect(plan.mangle, false); err != nil {
		return err
	}
	for _, cmds := range plan.local {
		for _, cmd := range cmds {
			if _, err = g.run("", "/opt/sbin/ip", cmd...); err != nil {
				return errBootLocal
			}
		}
	}
	return g.bootRuntime(saved, p, enable, false, check)
}

func (g *Guard) bootStatus(st *GuardStatus, owner bootBinding, err error, p routerProfile, running []string) {
	if err == nil {
		switch {
		case !st.Enabled || !st.Active:
			err = errBootNeedsGuard
		case st.bootMismatch:
			err = errBootBinding
		case owner.Pending != "" || !g.bootLocked(p, running):
			err = errBootSave
		default:
			err = g.bootRuntime(p.guardBinding(), p, true, false, verifyBlocking)
		}
	}
	if err != nil {
		st.BootError = err.Error()
		return
	}
	st.BootActive = true
}

func (g *Guard) ensureLayers(saved guardBinding, p routerProfile, boot bool) error {
	if boot && saved.Mark != p.Mark {
		// Do not rotate the filter when the new routing target or the
		// ownership of existing direct rules cannot be established.
		if _, err := g.planBoot(saved, p, true, verifyBlocking); err != nil {
			return err
		}
	}
	intent, err := g.reconcile(saved, p)
	if err != nil {
		return err
	}
	if boot {
		if err = g.bootRuntime(intent, p, true, true, verifyBlocking); err != nil {
			return err
		}
	}
	if fresh := p.guardBinding(); intent != fresh {
		return g.save(fresh)
	}
	return nil
}

func (g *Guard) SetBoot(enable bool) error { return g.setBoot(enable, nil) }
func (g *Guard) SetBootFor(enable bool, expected routerProfile) error {
	return g.setBoot(enable, &expected)
}

func (g *Guard) setBoot(enable bool, expected *routerProfile) error {
	return g.locked(func() error {
		enabled, saved, err := g.saved()
		if err != nil || !enabled {
			return errBootNeedsGuard
		}
		owned, owner, err := g.savedBoot()
		if err != nil {
			return err
		}
		if !owned && !enable {
			return nil
		}
		p, lines, err := g.discovery().profile(context.Background(), true)
		if err != nil {
			return err
		}
		if expected != nil && *expected != p {
			return errGuardChanged
		}
		if !saved.matches(p, true) {
			return errGuardBinding
		}
		if owned && !owner.matches(p) {
			return errBootBinding
		}
		a, b, err := g.configs(p, lines)
		if err != nil {
			return err
		}
		if a.rest != b.rest {
			return errBootDirty
		}
		if !owned && (a.locked || b.locked) {
			return errBootConfig
		}
		if owned && owner.Pending == "" && a.locked != b.locked {
			return errBootSave
		}
		// When both copies already permit the verified WAN, boot-off
		// only cleans up owned rules. Earlier main lookups need not be
		// safe for active protection. Retain all ownership checks.
		routing := verifyTransition
		if enable && a.locked {
			routing = verifyBlocking
		}
		if !enable && !a.locked && !b.locked {
			routing = verifyCleanup
		}
		scope := saved
		if saved.legacy() {
			scope = p.guardBinding()
		}
		plan, err := g.planBoot(scope, p, enable, routing)
		if err != nil {
			return err
		}
		if err = g.applyDirect(plan.mangle, true); err != nil {
			return err
		}
		// Catch a WAN change while probing the kernel or validating PPE
		// before claiming any new marker or changing either family.
		live, lines, err := g.discovery().profile(context.Background(), true)
		if err != nil || live != p {
			return errGuardChanged
		}
		cur, flash, err := g.configs(p, lines)
		if err != nil || cur != a || flash != b {
			return errBootDirty
		}
		if ok, binding, e := g.saved(); e != nil || !ok || binding != saved {
			return errGuardBinding
		}
		if ok, binding, e := g.savedBoot(); e != nil || ok != owned || binding != owner {
			return errBootBinding
		}
		intent, err := g.reconcile(saved, p)
		if err != nil {
			return err
		}
		target := p.bootBinding()
		if !enable {
			target.Pending = "disable"
		} else if !owned || owner.Pending != "" || !a.locked {
			target.Pending = "enable"
		}
		if owner != target && atomicWrite(g.bootPath(), markerBytes(target), 0600) != nil {
			return errBootState
		}
		if enable {
			if err = g.bootRuntime(intent, p, true, true, routing); err != nil {
				return err
			}
		}
		check := func() error {
			// KeeneticOS may rebuild both firewall and route tables after
			// the live permission change. A retry cannot pick a new target.
			var last error
			for range 6 {
				current, stored, err := g.bootConfigs(p)
				if err != nil {
					return err
				}
				if routing == verifyCleanup && (current != a || stored != b) {
					return errBootDirty
				}
				if enable {
					last = g.ensureLayers(intent, p, true)
				} else {
					// Keep both marks until old direct rules have also been
					// removed, even if the permission has already been saved.
					_, last = g.reconcile(intent, p)
				}
				if last == nil {
					return nil
				}
				time.Sleep(160 * time.Millisecond)
			}
			return last
		}
		if err = g.changeBootPolicy(p, enable, [2]bootConfig{a, b}, check); err != nil {
			return err
		}
		if !enable {
			if err = g.bootRuntime(intent, p, false, true, routing); err != nil {
				return err
			}
			if fresh := p.guardBinding(); intent != fresh {
				if err = g.save(fresh); err != nil {
					return err
				}
			}
			if os.Remove(g.bootPath()) != nil {
				return errBootState
			}
		} else if target.Pending != "" && atomicWrite(g.bootPath(), markerBytes(p.bootBinding()), 0600) != nil {
			return errBootState
		}
		return nil
	})
}
