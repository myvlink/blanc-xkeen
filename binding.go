package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// An active permission must have the same immutable identity as its filter.
// Only the filter marker owns the mutable mark and last validated Home address.
// A pending rotation records the one other mark verified before a partial commit.
type policyIdentity struct {
	Bridge     string `json:"bridge"`
	Policy     string `json:"policy"`
	PolicyName string `json:"policyName"`
	Table4     uint32 `json:"table4"`
	Table6     uint32 `json:"table6"`
}

type guardBinding struct {
	policyIdentity
	Address string `json:"address"`
	Prefix  int    `json:"prefix"`
	Mark    string `json:"mark"`
	Pending string `json:"pending,omitempty"`
}

type bootBinding struct {
	policyIdentity
	WAN     string `json:"wan"`
	Pending string `json:"pending,omitempty"`
}

func (p routerProfile) identity() policyIdentity {
	return policyIdentity{p.Bridge, p.Policy, p.PolicyName, p.Table4, p.Table6}
}

func (p routerProfile) guardBinding() guardBinding {
	return guardBinding{policyIdentity: p.identity(), Address: p.Address, Prefix: p.Prefix, Mark: p.Mark}
}

func (p routerProfile) bootBinding() bootBinding {
	return bootBinding{policyIdentity: p.identity(), WAN: p.WAN}
}

func (b policyIdentity) samePolicy(p policyIdentity) bool {
	if !strings.EqualFold(b.PolicyName, p.PolicyName) {
		return false
	}
	b.PolicyName = p.PolicyName
	return b == p
}

func (b bootBinding) matches(p routerProfile) bool {
	return b.samePolicy(p.identity()) && b.WAN == p.WAN
}

func (b policyIdentity) valid() bool {
	return bridgeID.MatchString(b.Bridge) && numberedID(b.Policy, "Policy") && policyLabel.MatchString(b.PolicyName) &&
		validPolicyTable(b.Table4) && validPolicyTable(b.Table6)
}

func validGuardMark(m string) bool { return m != "" && m != "111" && guardMark(m) == m }
func (b guardBinding) valid() bool {
	_, err := (routerProfile{Address: b.Address, Prefix: b.Prefix}).network()
	return err == nil && b.policyIdentity.valid() && validGuardMark(b.Mark) &&
		(b.Pending == "" || b.Pending != b.Mark && validGuardMark(b.Pending))
}

func (b guardBinding) allows(mark string) bool {
	return mark != "" && (mark == b.Mark || mark == b.Pending)
}

func (b guardBinding) legacy() bool { return b.Mark != "" && b.Policy == "" }

func (b guardBinding) matches(p routerProfile, refresh bool) bool {
	if b.legacy() {
		// 1.4.4 selected Xkeen by name and only operated on br0. The bare
		// mark cannot prove a rotation, a different LAN or another policy.
		return p.Bridge == b.Bridge && strings.EqualFold(p.PolicyName, b.PolicyName) && p.Mark == b.Mark
	}
	return b.samePolicy(p.identity()) && (refresh || b.Address == p.Address && b.Prefix == p.Prefix) &&
		(b.Pending == "" || b.allows(p.Mark))
}

var (
	errGuardBinding = errors.New("Изменились сеть Home или политика XKeen. Проверьте привязку защиты.")
	errBootBinding  = errors.New("Изменились политика XKeen или канал провайдера. Проверьте привязку защиты при загрузке.")
	errGuardChanged = errors.New("Параметры роутера изменились. Повторите проверку перед подтверждением.")
)

func (g *Guard) path() string     { return filepath.Join(g.dir, "guard.enabled") }
func (g *Guard) bootPath() string { return filepath.Join(g.dir, "boot.enabled") }

// Read only a private, bounded regular file, even if a path is replaced between
// calls. Compare canonical bytes to reject duplicate keys and unknown fields.
func readMarker(path string) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, errGuardState
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, true, errGuardState
	}
	const maxMarker = 512
	data, err := io.ReadAll(io.LimitReader(f, maxMarker+1))
	if err != nil {
		return nil, true, errGuardState
	}
	if len(data) > maxMarker {
		return nil, true, errGuardDamaged
	}
	return data, true, nil
}

func markerBytes(v any) []byte {
	b, _ := json.Marshal(v)
	return append(b, '\n')
}

func (g *Guard) saved() (bool, guardBinding, error) {
	data, present, err := readMarker(g.path())
	var b guardBinding
	if !present || err != nil {
		return present, b, err
	}
	if mark, ok := strings.CutSuffix(string(data), "\n"); ok && validGuardMark(mark) {
		return true, guardBinding{policyIdentity: policyIdentity{Bridge: "br0", PolicyName: "Xkeen"}, Mark: mark}, nil
	}
	if json.Unmarshal(data, &b) != nil || !b.valid() || !bytes.Equal(data, markerBytes(b)) {
		return true, guardBinding{}, errGuardDamaged
	}
	return true, b, nil
}

func (g *Guard) savedBoot() (bool, bootBinding, error) {
	data, present, err := readMarker(g.bootPath())
	var b bootBinding
	if !present {
		return false, b, nil
	}
	if err != nil {
		return true, b, errBootState
	}
	if string(data) == "Policy0 PPPoE0\n" {
		return true, bootBinding{policyIdentity: policyIdentity{"br0", "Policy0", "Xkeen", 4096, 4096}, WAN: "PPPoE0"}, nil
	}
	if json.Unmarshal(data, &b) != nil || !b.valid() || (b.Pending != "" && b.Pending != "enable" && b.Pending != "disable") || !providerID.MatchString(b.WAN) || len(b.WAN) > 64 || !bytes.Equal(data, markerBytes(b)) {
		return true, bootBinding{}, errBootState
	}
	return true, b, nil
}

func (g *Guard) save(b guardBinding) error {
	if !b.valid() || atomicWrite(g.path(), markerBytes(b), 0600) != nil {
		return errGuardState
	}
	return nil
}
