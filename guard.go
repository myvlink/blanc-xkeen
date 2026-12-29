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
	"path/filepath"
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

func guardPolicy(data []byte) string {
	var selected string
	seen := make(map[string]bool)
	for name, item := range configFields(data) {
		number, ok := strings.CutPrefix(name, "policy")
		if _, err := strconv.ParseUint(number, 10, 32); !ok || err != nil {
			continue
		}
		policy := configFields(item.raw)
		if policy == nil {
			return ""
		}
		mark := guardMark(policy["mark"].text())
		if mark != "" {
			if seen[mark] {
				return ""
			}
			seen[mark] = true
		}
		if strings.EqualFold(policy["description"].text(), "Xkeen") {
			if selected != "" || mark == "" {
				return ""
			}
			selected = mark
		}
	}
	return selected
}

type guardFamily struct {
	bin, suffix string
	local       []string
}

var guardFamilies = []guardFamily{
	{"/opt/sbin/iptables", "", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}},
	{"/opt/sbin/ip6tables", "6", []string{"fc00::/7", "fe80::/10", "ff00::/8"}},
}

func (f guardFamily) rules() []string {
	rules := []string{"-A BLANC_GUARD -o br0 -j RETURN"}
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
	guardMatch  = " -i br0 -m connmark --mark 0x"
	guardTarget = " -j BLANC_GUARD"
)

type guardView struct {
	chain, first bool
	marks, rules []string
}

func (v guardView) empty() bool { return !v.chain }

func (v guardView) active(f guardFamily, mark string) bool {
	return v.first && len(v.marks) == 1 && v.marks[0] == mark && slices.Equal(v.rules, f.rules())
}

var errGuardRules = errors.New("Не удалось подтвердить правила защиты IPv4 и IPv6.")

// Parse only our chain and references to it. Never replay arbitrary -S output
// (including Keenetic's interface annotations) in an iptables-restore script.
func (f guardFamily) parse(table string) (guardView, error) {
	var v guardView
	var policy, forward bool
	for raw := range strings.SplitSeq(table, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "-P FORWARD "):
			policy = true
		case line == "-N BLANC_GUARD":
			v.chain = true
		case strings.HasPrefix(line, "-A BLANC_GUARD "):
			v.rules = append(v.rules, line)
		case strings.Contains(line+" ", guardTarget+" ") || strings.Contains(line+" ", " -g BLANC_GUARD "):
			value := strings.TrimSuffix(strings.TrimPrefix(line, "-A FORWARD"+guardMatch), guardTarget)
			mark := guardMark(value)
			if mark == "" || line != "-A FORWARD"+guardMatch+mark+guardTarget {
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
		own := f.rules()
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
		lines = append(lines, f.rules()...)
	}
	for _, old := range v.marks {
		lines = append(lines, "-D FORWARD"+guardMatch+old+guardTarget)
	}
	if mark == "" {
		lines = append(lines, "-F BLANC_GUARD", "-X BLANC_GUARD")
	} else {
		lines = append(lines, "-I FORWARD 1"+guardMatch+mark+guardTarget)
	}
	return strings.Join(lines, "\n") + "\nCOMMIT\n"
}

type GuardStatus struct {
	BootEnabled bool   `json:"bootEnabled,omitempty"`
	BootActive  bool   `json:"bootActive,omitempty"`
	BootError   string `json:"bootError,omitempty"`
	Enabled     bool   `json:"enabled"`
	Active      bool   `json:"active"`
	Error       string `json:"error,omitempty"`
}

type Guard struct {
	dir       string
	run       func(stdin, name string, args ...string) (string, error)
	transport http.RoundTripper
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

func newGuard() *Guard {
	return &Guard{
		dir:       "/opt/etc/blanc-xkeen",
		transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		run: func(stdin, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cmd := guardExec(ctx, name, args...)
			cmd.Stdin = strings.NewReader(stdin)
			out, err := cmd.Output()
			return string(out), err
		},
	}
}

var (
	errGuardState    = errors.New("Не удалось прочитать или сохранить состояние защиты.")
	errGuardDamaged  = errors.New("Повреждено состояние защиты. Повторно включите или отключите её.")
	errGuardBusy     = errors.New("Защита занята. Повторите проверку.")
	errGuardRCI      = errors.New("Роутер не подтвердил текущую политику Xkeen. Повторите проверку.")
	errGuardPolicy   = errors.New("Нужна одна политика Xkeen с уникальной меткой.")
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
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return fn()
		}
		if err != syscall.EWOULDBLOCK || time.Now().After(deadline) {
			return errGuardBusy
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (g *Guard) path() string { return filepath.Join(g.dir, "guard.enabled") }

func (g *Guard) saved() (bool, string, error) {
	info, err := os.Lstat(g.path())
	if os.IsNotExist(err) {
		return false, "", nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return true, "", errGuardState
	}
	if info.Mode().Perm() != 0600 || info.Size() > 9 {
		return true, "", errGuardDamaged
	}
	data, err := os.ReadFile(g.path())
	if err != nil {
		return true, "", errGuardState
	}
	mark := guardMark(strings.TrimSuffix(string(data), "\n"))
	if mark == "" || string(data) != mark+"\n" {
		return true, "", errGuardDamaged
	}
	return true, mark, nil
}

func (g *Guard) policy() (string, error) {
	client := http.Client{Transport: g.transport, Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("http://127.0.0.1:79/rci/show/ip/policy")
	if err != nil {
		return "", errGuardRCI
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return "", errGuardRCI
	}
	if resp.StatusCode != http.StatusOK {
		return "", errGuardPolicy
	}
	const maxPolicy = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicy+1))
	if err != nil {
		return "", errGuardRCI
	}
	if len(data) > maxPolicy {
		return "", errGuardPolicy
	}
	mark := guardPolicy(data)
	if mark == "" {
		return "", errGuardPolicy
	}
	return mark, nil
}

// A nil view is unreadable or unsafe to change. Keep the other family
// available for repair even when one of the firewall tools is down.
type guardTables [2]*guardView

func (v guardView) owned(f guardFamily, saved string) bool {
	if v.empty() || slices.Equal(v.rules, f.rules()) {
		return true
	}
	// A jump with a plausible mark is not proof of ownership. For damaged
	// chains require the prior marker and reject unrelated references.
	if saved == "" {
		return false
	}
	for _, mark := range v.marks {
		if mark != saved {
			return false
		}
	}
	return true
}

func (g *Guard) tables(saved string) (guardTables, error) {
	var tables guardTables
	var failure error
	for i, f := range guardFamilies {
		text, err := g.run("", f.bin, "-w", "-t", "filter", "-S")
		if err != nil {
			if failure == nil {
				failure = errGuardRules
			}
			continue
		}
		view, err := f.parse(text)
		if err != nil || !view.owned(f, saved) {
			failure = errGuardConflict
			continue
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

func (g *Guard) Status() (st GuardStatus) {
	err := g.locked(func() error {
		enabled, saved, err := g.saved()
		st.Enabled = enabled
		defer g.bootStatus(&st, saved)
		if err != nil {
			return err
		}
		tables, err := g.tables(saved)
		if err != nil {
			return err
		}
		if !enabled && tables.matches("") {
			return nil
		}
		mark, err := g.policy()
		if !enabled {
			st.Active = err == nil && tables.matches(mark)
			return errGuardOrphan
		}
		if err != nil {
			return err
		}
		st.Active = tables.matches(mark)
		if saved != mark || !st.Active {
			return errGuardRules
		}
		return nil
	})
	if err != nil {
		st.Error = err.Error()
	}
	return st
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

func (g *Guard) reconcile(saved, mark string) error {
	current, err := g.tables(saved)
	if mark == saved {
		// Repair any available family under the existing proof of ownership.
		return g.update(current, mark)
	}
	// Creating or rotating the marker requires both snapshots. Otherwise
	// an unseen foreign chain could become a repair candidate on retry.
	if err != nil {
		return err
	}
	if saved != "" {
		// During rotation the old marker still identifies damaged rules.
		// Already updated families can be identified by their exact rules.
		if err := g.update(current, mark); err != nil {
			return err
		}
	}
	if atomicWrite(g.path(), []byte(mark+"\n"), 0600) != nil {
		return errGuardState
	}
	if saved == "" {
		// Persist first-time intent before the first commit, so an interrupted
		// installation can be completed by the next hook.
		return g.update(current, mark)
	}
	return nil
}

func (g *Guard) update(current guardTables, mark string) error {
	return g.repair(current, mark, [2]string{mark, mark})
}

// An empty target skips that family during rollback. Never remove rules here.
func (g *Guard) repair(current guardTables, saved string, targets [2]string) error {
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

func (g *Guard) restoreWithoutRCI(saved string) error {
	current, _ := g.tables(saved)
	// A partial rotation leaves the old marker on disk. Never undo a
	// working family on that evidence. A single verified live mark can
	// protect a missing family until RCI comes back, without persisting it.
	var live string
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
		live = saved
	}
	return g.update(current, live)
}

func (g *Guard) enable(saved string) error {
	mark, err := g.policy()
	if err != nil {
		// RCI may not be running yet during Entware boot. Block switching
		// until it confirms the policy, even if the firewall was restored.
		if err == errGuardRCI && saved != "" {
			if installErr := g.restoreWithoutRCI(saved); installErr != nil {
				return installErr
			}
		}
		return err
	}
	return g.reconcile(saved, mark)
}

func (g *Guard) Ensure() error {
	return g.locked(func() error {
		enabled, saved, err := g.saved()
		if err != nil || !enabled {
			return err
		}
		return g.ensureLayers(saved)
	})
}

func (g *Guard) Set(enabled bool) error {
	return g.locked(func() error {
		present, saved, err := g.saved()
		if err != nil && err != errGuardDamaged {
			return err
		}
		if enabled {
			return g.ensureLayers(saved)
		}
		if owned, e := g.bootOwned(); e != nil || owned {
			return errBootFirst
		}
		return g.disable(present, saved)
	})
}

func (g *Guard) disable(present bool, saved string) error {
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
		scripts[i] = before[i].restore(f, "")
		if _, err := g.run(scripts[i], f.bin+"-restore", "--test", "--noflush"); err != nil {
			return errGuardRules
		}
	}
	var rollback [2]string
	for i, f := range guardFamilies {
		if scripts[i] == "" {
			continue
		}
		// A partial rotation can leave different marks. Record each before
		// attempting its commit, since a timeout can hide a successful commit.
		rollback[i] = saved
		if len(before[i].marks) == 1 {
			rollback[i] = before[i].marks[0]
		}
		if _, runErr := g.run(scripts[i], f.bin+"-restore", "--noflush"); runErr != nil {
			err = errGuardRules
			break
		}
	}
	if err == nil && scripts != [2]string{} {
		if actual, verifyErr := g.tables(""); verifyErr != nil || !actual.matches("") {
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
