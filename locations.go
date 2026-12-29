package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// These two types only go to disk. The source is kept solely for HTTPS refresh.
type storedLocation struct {
	Location
	Params json.RawMessage `json:"params,omitempty"`
}

type subscription struct {
	Bindings locationBindings `json:"bindings,omitempty"`
	Source   string           `json:"source,omitempty"`
	Nodes    []storedLocation `json:"nodes"`
}

type dashboard struct {
	protectionSnapshot
	HomeError         string      `json:"homeError,omitempty"`
	EmergencyOff      bool        `json:"emergencyOff,omitempty"`
	BootMismatch      bool        `json:"bootMismatch"`
	ParametersChanged bool        `json:"parametersChanged,omitempty"`
	Probe             probeStatus `json:"probe"`
	Update            updateState `json:"update"`
	Active            []string    `json:"active"`
	Unchanged         bool        `json:"unchanged,omitempty"`
	Revision          string      `json:"revision"`
	Locations         []Location  `json:"locations"`
	Current           string      `json:"current"`
	Configured        bool        `json:"configured"`
	Refreshable       bool        `json:"refreshable"`
	Backup            bool        `json:"backup"`
}

func (p *panel) stateFile() string { return filepath.Join(p.config.StateDir, "subscription.json") }

func (p *panel) loadLocations() error {
	data, err := readPrivateFile(p.stateFile())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved subscription
	if json.Unmarshal(data, &saved) != nil || len(saved.Nodes) == 0 || len(saved.Nodes) > maxFeedLocations {
		return errors.New("повреждён список локаций")
	}
	p.source = saved.Source
	if p.source != "" {
		p.bindings = saved.Bindings
	}
	var credentials feedCredentials
	for _, node := range saved.Nodes {
		item := node.Location
		item.Outbound = node.Params
		if item.ID == "" || item.Name == "" || (item.Reason == "" && len(item.Outbound) == 0) {
			return errors.New("повреждена запись подписки")
		}
		// Older feeds may contain transport tokens in other nodes' labels.
		var out outboundProfile
		if len(item.Outbound) != 0 && json.Unmarshal(item.Outbound, &out) == nil {
			s := &out.StreamSettings
			credentials.collectTransport(s.GRPCSettings.ServiceName, s.WSSettings.Path, s.XHTTPSettings.Path, s.RealitySettings.SpiderX)
		}
		p.locations = append(p.locations, item)
	}
	credentials.sanitizeNames(p.locations)
	if p.source != "" {
		hideSourceCredentials(p.source, p.locations)
	}
	return nil
}

func (p *panel) importLocations(ctx context.Context, source string) error {
	source = cleanFeedText(source)
	scheme, _, _ := strings.Cut(source, "://")
	remote := strings.EqualFold(scheme, "https")
	if remote && len(source) <= maxFeedLink {
		if link, err := url.Parse(source); err == nil && strings.EqualFold(strings.TrimSuffix(link.Hostname(), "."), "xkeen.blancvpn.tools") {
			return errors.New("Это страница генератора. Скопируйте персональную ссылку на подписку из кабинета BlancVPN.")
		}
	}
	nodes, err := p.fetch(ctx, source)
	if err != nil {
		if remote {
			return errors.New("Не удалось загрузить локации. Проверьте персональную ссылку, срок действия подписки и подключение роутера к интернету.")
		}
		return err // parseFeed only produces fixed validation messages.
	}
	if len(nodes) == 0 {
		return errors.New("В подписке нет локаций. Проверьте данные.")
	}
	var saved subscription
	if remote {
		saved.Source = source
		if source == p.source {
			saved.Bindings = p.captureBindings()
		}
		hideSourceCredentials(source, nodes)
	}
	for _, node := range nodes {
		saved.Nodes = append(saved.Nodes, storedLocation{node, node.Outbound})
	}
	raw, err := json.Marshal(saved)
	if err != nil || atomicWrite(p.stateFile(), raw, 0600) != nil {
		return errors.New("Не удалось сохранить подписку. Проверьте свободное место на роутере.")
	}
	p.source, p.locations, p.bindings = saved.Source, nodes, saved.Bindings
	return nil
}

// Protect display names at import and when loading an older saved feed.
// A subscription URL can carry its token as a bare query key, e.g. ?token.
func hideSourceCredentials(source string, nodes []Location) {
	link, err := url.Parse(source)
	if err != nil {
		return
	}
	credentials := feedCredentials{tokens: make(map[string]bool)}
	values := append(strings.Split(link.Path, "/"), link.Hostname(), link.Fragment)
	for key, query := range link.Query() {
		values = append(values, key)
		values = append(values, query...)
	}
	for _, value := range values {
		value = strings.ToLower(value)
		if len(value) >= 6 {
			credentials.replacements = append(credentials.replacements, value, "")
		} else if value != "" {
			credentials.tokens[value] = true
		}
	}
	credentials.sanitizeNames(nodes)
}

type outboundProfile struct {
	Settings struct {
		VNext []struct {
			Address string
			Port    int
			Users   []struct{ ID, Flow string }
		}
	}
	StreamSettings struct {
		Network, Security string
		TLSSettings       struct {
			ServerName, Fingerprint string
			AllowInsecure           bool
			ALPN                    []string `json:",omitempty"`
		}
		RealitySettings struct{ ServerName, PublicKey, ShortID, Fingerprint, SpiderX string }
		WSSettings      struct {
			Path, Host string
			Headers    struct{ Host string }
		}
		GRPCSettings struct {
			ServiceName, Authority string
			MultiMode              bool
		}
		XHTTPSettings struct{ Path, Host, Mode string }
	}
}

// Compare actual endpoint and account settings, accepting the generator's
// optional empty fields. Do not infer whether the remote VPN is reachable.
func endpoint(raw json.RawMessage) string {
	var out outboundProfile
	if json.Unmarshal(raw, &out) != nil || len(out.Settings.VNext) != 1 || len(out.Settings.VNext[0].Users) != 1 {
		return ""
	}
	stream := &out.StreamSettings
	if stream.Network == "" || stream.Network == "raw" {
		stream.Network = "tcp"
	}
	if stream.Security == "reality" {
		stream.TLSSettings.AllowInsecure = false
		if stream.RealitySettings.Fingerprint == "" {
			stream.RealitySettings.Fingerprint = "chrome"
		}
		if stream.RealitySettings.SpiderX == "" {
			stream.RealitySettings.SpiderX = "/"
		}
	}
	if stream.Network == "ws" {
		ws := &stream.WSSettings
		if ws.Path == "" {
			ws.Path = "/"
		}
		if ws.Host == "" {
			ws.Host = ws.Headers.Host
		}
		ws.Headers.Host = ""
	}
	if stream.Network == "xhttp" {
		if stream.XHTTPSettings.Path == "" {
			stream.XHTTPSettings.Path = "/"
		}
		if stream.XHTTPSettings.Mode == "" {
			stream.XHTTPSettings.Mode = "auto"
		}
	}
	normalized, _ := json.Marshal(out)
	return string(normalized)
}

func (p *panel) view() dashboard {
	live, err := p.config.Current()
	guard, profile := p.config.Guard.Snapshot()
	state := dashboard{
		protectionSnapshot: protectionSnapshot{Guard: guard, Profile: profile},
		BootMismatch:       guard.bootMismatch,
		Probe:              p.probeSnapshot(), Locations: p.locations, Active: []string{}, Configured: err == nil,
		Refreshable: p.source != "", Backup: err == nil && p.config.HasBackup(),
	}
	if profile.Error != "" {
		state.HomeError = profile.Error
		state.EmergencyOff = guard.Enabled && !guard.BootEnabled && profile.Error == errRCIUnavailable.Error()
	} else if profile.Address == "" {
		// Failure to acquire the guard lock can precede all discovery.
		state.HomeError = guard.Error
		if state.HomeError == "" {
			state.HomeError = errHome.Error()
		}
	} else if profile.Address != p.home.Address || profile.Prefix != p.home.Prefix || profile.Bridge != p.home.Bridge {
		state.HomeError = "Сеть Home изменилась. Проверьте адрес, маску и мост, затем перезапустите панель."
	}
	// Lengths and quoting must stay unambiguous even for absent fields.
	// Include the exact network target as well as the firewall and outbound.
	snapshot, _ := json.Marshal(state.protectionSnapshot)
	state.Revision = fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s:%t:%t:%s:%s", p.generation, state.Backup, state.BootMismatch, snapshot, live)))
	state.Update = p.updates.State(state.Revision)
	if current := endpoint(live); current != "" {
		for _, loc := range p.locations {
			if loc.Reason == "" && endpoint(loc.Outbound) == current {
				if state.Current == "" {
					state.Current = loc.ID
				}
				state.Active = append(state.Active, loc.ID)
			}
		}
	}
	if err == nil && state.Current == "" {
		state.Current = p.rememberedID(live)
		state.ParametersChanged = state.Current != ""
	}
	return state
}
