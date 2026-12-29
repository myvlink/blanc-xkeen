package main

import (
	"strings"
	"testing"
)

const xkeenSettings = `#!/bin/sh
PATH=/opt/bin:/opt/sbin:$PATH
name_policy="xkeen"
_uname_r="$(uname -r)"
table_id="111"
table_mark="0x111"
inject_var table_id "$table_id"
inject_var table_mark "$table_mark"
ip route add local default dev lo table "$table_id"
`

func TestXKeenSettings(t *testing.T) {
	for _, setting := range []struct {
		key, want, fallback string
		variable            settingPattern
	}{
		{"name_policy", "xkeen", "Xkeen", policyVariable},
		{"table_id", "111", "", tableIDVar},
		{"table_mark", "0x111", "", tableMarkVar},
	} {
		key := setting.key
		read := "printf '%s' \\\n  \"$" + key + "\"\n"
		other := "other_" + key + "=Office"
		split := key[:1] + "\\\n" + key[1:4] + "\\\n" + key[4:] + "=Office"
		for _, tc := range []struct{ name, script, want string }{
			{"absent", read, setting.fallback},
			{"read", xkeenSettings + read, setting.want},
			{"read after many comments", xkeenSettings + strings.Repeat("mode=auto # note\\\n", 8192) + read, setting.want},
			{"local route after comment", xkeenSettings + "mode=auto # note\\\nip route add lo\\\ncal default dev lo table \"$table_id\"", setting.want},
			{"ordinary argument ending in read", xkeenSettings + "mode=auto # note\\\necho thread table_id\n", setting.want},
			{"longer identifier", xkeenSettings + "mode=auto \\\n  " + other + "\n", setting.want},
			{"space before continuation", xkeenSettings + "mode=auto \\\n" + other, setting.want},
		} {
			t.Run(key+"/"+tc.name, func(t *testing.T) {
				got, err := literalSetting(tc.script, key, setting.variable, setting.fallback)
				if err != nil || got != tc.want {
					t.Fatalf("got %q, %v, want %q", got, err, tc.want)
				}
			})
		}
		for _, tc := range []struct{ name, script string }{
			{"quoted read", xkeenSettings + "read -r \"" + key + "\" < settings.conf"},
			{"quoted unset", xkeenSettings + "unset '" + key + "'"},
			{"for loop", xkeenSettings + "for " + key + " in 112; do :; done"},
			{"joined for loop", xkeenSettings + "mode=auto # note\\\nfo\\\nr " + key[:2] + "\\\n" + key[2:] + "; do :; done"},
			{"quoted read after comment", xkeenSettings + "mode=auto # note\\\nre\\\nad -r \"" + key[:2] + "\\\n" + key[2:] + "\""},
			{"quoted unset after two comments", xkeenSettings + "mode=auto # note\\\nother=1 # note\\\nun\\\nset '" + key[:2] + "\\\n" + key[2:] + "'"},
			{"after command", "start_service\n" + key + "=" + setting.want},
			{"late overwrite", xkeenSettings + read + key + "=Office"},
			{"physical after comment", xkeenSettings + "mode=auto # note\\\n" + key + "=Office # note\\\nother=1"},
			{"joined", xkeenSettings + split},
			{"joined declaration", xkeenSettings + "re\\\nad " + key[:2] + "\\\n" + key[2:]},
			{"unset after comment", xkeenSettings + "mode=auto # note\\\nun\\\nset " + key[:2] + "\\\n" + key[2:]},
			{"read after two comments", xkeenSettings + "mode=auto # note\\\nother=1 # note\\\nre\\\nad " + key[:2] + "\\\n" + key[2:]},
			{"quoted hash after comment", xkeenSettings + "echo ok # note\\\nIFS='#' re\\\nad " + key[:2] + "\\\n" + key[2:]},
			{"unset between comments", xkeenSettings + "mode=auto # note\\\nun\\\nset " + key[:2] + "\\\n" + key[2:] + " # end\\\nother=1"},
			{"joined after comment", xkeenSettings + "mode=auto # note\\\n" + split},
			{"longer identifier and overwrite", xkeenSettings + other + " # note\\\n" + split},
			{"split longer identifier", xkeenSettings + "other_" + split},
			{"dynamic prefix", xkeenSettings + "eval $\\\n" + other},
			{"ambiguous expansion", xkeenSettings + "echo \\\n \"$" + key + "=Office\""},
		} {
			t.Run(key+"/"+tc.name, func(t *testing.T) {
				got, err := literalSetting(tc.script, key, setting.variable, setting.fallback)
				if err != errPolicyName || got != "" {
					t.Fatalf("accepted ambiguous setting, got %q, %v", got, err)
				}
			})
		}
	}
}

func BenchmarkXKeenSettings(b *testing.B) {
	const body = `apply_rules() {
    enabled=1
    iface="$device"
    port=443
    if [ "$enabled" = 1 ]; then
        iptables -t mangle -A PREROUTING \
            -i "$iface" -p tcp --dport "$port" \
            -j RETURN
    fi
}
`
	script := xkeenSettings + strings.Repeat(body, (178<<10)/len(body)) + `printf '%s' \
    "$name_policy" "$table_id" "$table_mark"
`
	b.SetBytes(int64(len(script)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		name, e1 := literalSetting(script, "name_policy", policyVariable, "Xkeen")
		id, e2 := literalSetting(script, "table_id", tableIDVar, "")
		mark, e3 := literalSetting(script, "table_mark", tableMarkVar, "")
		if e1 != nil || e2 != nil || e3 != nil || name != "xkeen" || id != "111" || mark != "0x111" {
			b.Fatal(name, id, mark, e1, e2, e3)
		}
	}
}
