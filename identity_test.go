package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const identityFeed = "https://sub.example.net/unique-token"

func rotatingNode(name, host, sid string) string {
	return testFeedURL + "type=tcp&security=reality&fp=chrome&pbk=" + testFeedKey + "&sni=" + host + "&sid=" + sid + "#" + name
}

func TestLocationIdentitySurvivesRefresh(t *testing.T) {
	c := makePanel(t)
	const la = "🇺🇸 Лос-Анджелес, США, Extra"
	const tokyo = "🇯🇵 Токио, Япония, Extra"
	first := rotatingNode(la, "one.test", "aa01")
	feed := first + "\n" + rotatingNode(tokyo, "two.test", "bb01")
	fetch := func(context.Context, string) ([]Location, error) { return parseFeed([]byte(feed)) }
	c.app.fetch = fetch
	s := c.state("import", c.login().source(identityFeed))
	s = c.state("apply", s.choose(0))
	if s.Current == "" {
		t.Fatal("initial choice not active")
	}
	file := filepath.Join(c.app.config.Dir, outboundFile)
	original, _ := os.ReadFile(file)
	checkOld := func(v clientState, idx int) {
		t.Helper()
		if !v.ParametersChanged || v.Current != v.Locations[idx].ID || len(v.Active) != 0 {
			t.Fatalf("lost location or treated new parameters as already applied: current=%q active=%v", v.Current, v.Active)
		}
		checkConfigFile(t, file, string(original))
	}
	// The new Tokyo profile reuses the old LA address, account, key and SID.
	feed = rotatingNode(tokyo, "three.test", "aa01") + "\n" + rotatingNode(la, "four.test", "cc01")
	s = c.state("refresh", s.action())
	checkOld(s, 1)
	reloaded, err := newPanel(c.app.config, testLAN())
	if err != nil {
		t.Fatal(err)
	}
	c.app = reloaded
	c.app.fetch = fetch
	s = c.login()
	checkOld(s, 1)
	feed = rotatingNode("🇺🇸  ЛОС-АНДЖЕЛЕС, США, Extra", "five.test", "ff00") + "\n" + rotatingNode(tokyo, "six.test", "bb02")
	s = c.state("refresh", s.action())
	checkOld(s, 0)
	s = c.state("apply", s.choose(0))
	if s.ParametersChanged || s.Unchanged || s.Current != s.Locations[0].ID || len(s.Active) != 1 {
		t.Fatal("refresh blocked applying new credentials")
	}
	s = c.state("restore", s.action())
	checkOld(s, 0)
	s = c.state("apply", s.choose(1))
	feed = rotatingNode(la, "seven.test", "aabb") + "\n" + rotatingNode(tokyo, "eight.test", "ccdd")
	s = c.state("refresh", s.action())
	if s.Current != s.Locations[1].ID {
		t.Fatal("new selection not captured")
	}
	s = c.state("restore", s.action())
	checkOld(s, 0)
	// A manual change to the live outbound invalidates its remembered identity.
	writeConfigFile(t, file, strings.ReplaceAll(string(original), "one.test", "other.test"))
	if c.state("state", nil).Current != "" {
		t.Fatal("manual change not detected")
	}
}

func TestLocationIdentityDoesNotGuess(t *testing.T) {
	for _, kind := range []string{"removed", "ambiguous", "account", "subscription", "anonymous", "transport", "oldDuplicate"} {
		t.Run(kind, func(t *testing.T) {
			c := makePanel(t)
			name := "Город"
			if kind == "anonymous" {
				name = ""
			}
			feed := rotatingNode(name, "old.test", "0102")
			if kind == "oldDuplicate" {
				feed += "\n" + rotatingNode(name, "other.test", "0506")
			}
			c.app.fetch = func(context.Context, string) ([]Location, error) { return parseFeed([]byte(feed)) }
			s := c.state("import", c.login().source(identityFeed))
			s = c.state("apply", s.choose(0))
			feed = rotatingNode(name, "new.test", "0304")
			link := identityFeed
			switch kind {
			case "removed":
				feed = rotatingNode("Сосед", "new.test", "0102")
			case "ambiguous":
				feed += "\n" + rotatingNode(name, "different.test", "0506")
			case "account":
				feed = strings.ReplaceAll(feed, testFeedUUID, "another-user")
			case "subscription":
				link += "2"
			case "transport":
				feed = testFeedURL + "type=ws&security=tls#" + name
			}
			s = c.state("import", s.source(link))
			if s.Current != "" || len(s.Active) != 0 {
				t.Fatal("incorrect match")
			}
		})
	}
}
