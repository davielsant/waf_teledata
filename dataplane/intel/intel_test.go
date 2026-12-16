package intel

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func snap(t *testing.T, entries ...Entry) *Table {
	t.Helper()
	raw, _ := json.Marshal(Snapshot{Format: Format, Version: "20261214T000000Z-000", Entries: entries})
	tb, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func TestLookupPrecedenceAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	later, earlier := now.Add(time.Hour), now.Add(-time.Second)
	tb := snap(t,
		Entry{CIDR: "203.0.113.0/24", Action: Block, Expires: later, Sources: []string{"spamhaus-drop"}},
		Entry{CIDR: "203.0.113.7/32", Action: Allow, Expires: later, Sources: []string{"manual-allow"}},
		Entry{CIDR: "198.51.100.0/24", Action: Score, Score: 30, Expires: later, Sources: []string{"tor-exits"}},
		Entry{CIDR: "198.51.100.9/32", Action: Score, Score: 51, Expires: later, Sources: []string{"feed-a", "feed-b"}},
		Entry{CIDR: "192.0.2.0/24", Action: Block, Expires: earlier, Sources: []string{"manual"}},
		Entry{CIDR: "2001:db8::/32", Action: Block, Expires: later, Sources: []string{"manual"}},
	)
	cases := []struct {
		ip    string
		want  Action
		score int
		cidr  string
	}{
		{"203.0.113.1", Block, 0, "203.0.113.0/24"},
		{"203.0.113.7", Allow, 0, "203.0.113.7/32"}, // allow wins over a covering block
		{"198.51.100.1", Score, 30, "198.51.100.0/24"},
		{"198.51.100.9", Score, 51, "198.51.100.9/32"}, // highest score
		{"192.0.2.5", "", 0, ""},                       // expired: ignored by the data plane itself
		{"2001:db8::1", Block, 0, "2001:db8::/32"},
		{"::ffff:203.0.113.1", Block, 0, "203.0.113.0/24"}, // IPv4-mapped
		{"10.0.0.1", "", 0, ""},
	}
	for _, c := range cases {
		v := tb.Lookup(netip.MustParseAddr(c.ip), now)
		if v.Action != c.want || v.Score != c.score || v.CIDR != c.cidr {
			t.Errorf("%s: got %+v, want %s/%d/%s", c.ip, v, c.want, c.score, c.cidr)
		}
	}
	if v := (*Table)(nil).Lookup(netip.MustParseAddr("203.0.113.1"), now); v.Action != "" {
		t.Errorf("nil table matched: %+v", v)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	bad := []Snapshot{
		{Format: 3}, // unknown format
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.1/24", Action: Block, Expires: exp}}}, // non-canonical
		{Format: Format, Entries: []Entry{{CIDR: "nonsense", Action: Block, Expires: exp}}},
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.0/24", Action: "deny", Expires: exp}}},
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.0/24", Action: Score, Score: 0, Expires: exp}}},
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.0/24", Action: Block}}}, // no expiry
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.0/24", Action: Block, Expires: exp, Sources: []string{"Bad Name"}}}},
		{Format: Format, Entries: []Entry{{CIDR: "203.0.113.0/24", Action: Block, Expires: exp}, {CIDR: "203.0.113.0/24", Action: Allow, Expires: exp}}},
	}
	for i, s := range bad {
		raw, _ := json.Marshal(s)
		if _, err := Parse(raw); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if _, err := Parse([]byte(`{"format":1,"entries":[],"extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestCrawlerVerification(t *testing.T) {
	now := time.Now()
	tb := snap(t,
		Entry{CIDR: "66.249.64.0/27", Action: Allow, Expires: now.Add(time.Hour), Sources: []string{"googlebot"}},
		Entry{CIDR: "10.231.250.210/32", Action: Allow, Expires: now.Add(time.Hour), Sources: []string{"googlebot-lab"}},
		Entry{CIDR: "198.51.100.0/24", Action: Allow, Expires: now.Add(time.Hour), Sources: []string{"manual-allow"}},
		Entry{CIDR: "203.0.113.0/24", Action: Allow, Expires: now.Add(-time.Second), Sources: []string{"googlebot"}},
	)
	for ip, want := range map[string]bool{"66.249.64.5": true, "10.231.250.210": true, "10.231.250.211": false, "198.51.100.1": false, "203.0.113.1": false} {
		if got := tb.AllowedBy(netip.MustParseAddr(ip), now, "googlebot"); got != want {
			t.Errorf("%s: verified=%v, want %v", ip, got, want)
		}
	}
	if !tb.HasRanges("googlebot") || tb.HasRanges("bingbot") || (*Table)(nil).HasRanges("googlebot") {
		t.Error("HasRanges")
	}
	if c, ok := ClaimedCrawler("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"); !ok || c.Source != "googlebot" {
		t.Error("Googlebot UA not recognised")
	}
	if _, ok := ClaimedCrawler("Mozilla/5.0 (Windows NT 10.0) Firefox/133.0"); ok {
		t.Error("browser UA taken for a crawler")
	}
}

// Phase 9 (ADR-0015): an organization's entries apply to its sites only; its allow entries can
// override a global block for itself, never for others.
func TestOrganizationScope(t *testing.T) {
	a, b := "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-0000000000b2"
	exp := time.Now().Add(time.Hour)
	snap := Snapshot{Format: Format, Version: "v", Entries: []Entry{
		{CIDR: "198.51.100.7/32", Action: Block, Expires: exp, Sources: []string{"manual"}, Org: a},
		{CIDR: "203.0.113.0/24", Action: Block, Expires: exp, Sources: []string{"spamhaus-drop-v4"}},
		{CIDR: "203.0.113.9/32", Action: Allow, Expires: exp, Sources: []string{"manual-allow"}, Org: b},
	}}
	raw, _ := json.Marshal(snap)
	tb, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cases := []struct {
		ip, org string
		want    Action
	}{
		{"198.51.100.7", a, Block}, {"198.51.100.7", b, ""}, {"198.51.100.7", "", ""},
		{"203.0.113.9", a, Block}, {"203.0.113.9", b, Allow}, {"203.0.113.10", b, Block},
	}
	for _, c := range cases {
		if v := tb.LookupOrg(netip.MustParseAddr(c.ip), c.org, now); v.Action != c.want {
			t.Errorf("%s for org %q: %q, want %q", c.ip, c.org, v.Action, c.want)
		}
	}
	// Format 1 snapshots still load; an organization scope needs format 2 and a valid id.
	old := Snapshot{Format: 1, Version: "v", Entries: []Entry{{CIDR: "192.0.2.0/24", Action: Block, Expires: exp}}}
	raw, _ = json.Marshal(old)
	if _, err := Parse(raw); err != nil {
		t.Fatalf("format 1: %v", err)
	}
	old.Entries[0].Org = a
	raw, _ = json.Marshal(old)
	if _, err := Parse(raw); err == nil {
		t.Fatal("org scope accepted in format 1")
	}
	snap.Entries[0].Org = "not-an-org"
	raw, _ = json.Marshal(snap)
	if _, err := Parse(raw); err == nil {
		t.Fatal("invalid org accepted")
	}
}
