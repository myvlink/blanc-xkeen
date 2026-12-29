package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// A VLESS URL identifies a particular set of credentials. The subscription
// may rotate them without changing the location. Bind a known live outbound
// to a unique label within the same subscription, account and transport.
type locationBindings map[string]string

func outboundKey(raw json.RawMessage) string {
	// Decode with UseNumber to preserve arbitrary values in manually edited files.
	var value map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil || len(value) == 0 {
		return ""
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(canonical))
}

func locationKey(loc Location) string {
	if loc.Reason != "" || loc.Name == "" || strings.HasPrefix(loc.Name, "Сервер №") {
		return ""
	}
	var out outboundProfile
	if json.Unmarshal(loc.Outbound, &out) != nil || len(out.Settings.VNext) != 1 || len(out.Settings.VNext[0].Users) != 1 {
		return ""
	}
	user := out.Settings.VNext[0].Users[0].ID
	if user == "" {
		return ""
	}
	name := strings.ToLower(strings.Join(strings.Fields(loc.Name), " "))
	data, _ := json.Marshal([]string{name, user, loc.Network, loc.Security})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (p *panel) rememberedID(live json.RawMessage) string {
	if len(p.bindings) == 0 {
		return ""
	}
	return uniqueLocationID(p.locations, p.bindings[outboundKey(live)])
}

func uniqueLocationID(locations []Location, key string) string {
	if key == "" {
		return ""
	}
	id := ""
	for _, loc := range locations {
		if locationKey(loc) == key {
			if id != "" {
				return ""
			} // duplicate label in this account
			id = loc.ID
		}
	}
	return id
}

// Called before replacing the cached subscription. Only two revisions can
// become live without a fresh selection: today's config and its undo copy.
func (p *panel) captureBindings() locationBindings {
	saved := locationBindings{}
	capture := func(data []byte) {
		field, err := activeOutbound(data)
		if err != nil {
			return
		}
		key := outboundKey(field.raw)
		if key == "" {
			return
		}
		if old := p.bindings[key]; old != "" {
			saved[key] = old
			return
		}
		current := endpoint(field.raw)
		if current == "" {
			return
		}
		var match string
		for _, loc := range p.locations {
			if loc.Reason != "" || endpoint(loc.Outbound) != current {
				continue
			}
			// Equivalent aliases with different names cannot be distinguished.
			if match != "" {
				return
			}
			match = locationKey(loc)
			if match == "" {
				return
			}
		}
		if uniqueLocationID(p.locations, match) != "" {
			saved[key] = match
		}
	}
	cur, err := readConfig(filepath.Join(p.config.Dir, outboundFile))
	if err != nil {
		return p.bindings
	}
	capture(cur.data)
	if prev, err := readConfig(p.config.backupPath(cur.data)); err == nil {
		capture(prev.data)
	}
	return saved
}
