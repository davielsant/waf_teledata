package intel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	dp "github.com/davielsant/waf_teledata/dataplane/intel"
)

func entryFor(t *testing.T, es []dp.Entry, cidr string) *dp.Entry {
	t.Helper()
	for i := range es {
		if es[i].CIDR == cidr {
			return &es[i]
		}
	}
	return nil
}

func TestCorroborationRule(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	h := func(n int) time.Time { return now.Add(time.Duration(n) * time.Hour) }
	p := netip.MustParsePrefix
	inds := []Indicator{
		// A single low-reliability source: score only, never a block.
		{Prefix: p("198.51.100.1/32"), Source: "feed-a", Kind: KindFeed, Reliability: 0.5, Expires: h(5)},
		// Two low-reliability sources: block until the second-latest expires (h(3)).
		{Prefix: p("198.51.100.2/32"), Source: "feed-a", Kind: KindFeed, Reliability: 0.5, Expires: h(5)},
		{Prefix: p("198.51.100.2/32"), Source: "feed-b", Kind: KindFeed, Reliability: 0.5, Expires: h(3)},
		// One high-reliability source blocks alone.
		{Prefix: p("203.0.113.0/24"), Source: "spamhaus-drop-v4", Kind: KindFeed, Reliability: 0.95, Expires: h(24)},
		// The same source twice is not corroboration.
		{Prefix: p("198.51.100.3/32"), Source: "feed-a", Kind: KindFeed, Reliability: 0.5, Expires: h(2)},
		{Prefix: p("198.51.100.3/32"), Source: "feed-a", Kind: KindFeed, Reliability: 0.5, Expires: h(4)},
		// Allowlisted although two sources list it.
		{Prefix: p("198.51.100.4/32"), Source: "feed-a", Kind: KindFeed, Reliability: 0.5, Expires: h(5)},
		{Prefix: p("198.51.100.4/32"), Source: "feed-b", Kind: KindFeed, Reliability: 0.5, Expires: h(5)},
		{Prefix: p("198.51.100.4/32"), Source: "manual-allow", Kind: KindAllow, Reliability: 1, Expires: h(1)},
		// Expired indicators are ignored.
		{Prefix: p("198.51.100.5/32"), Source: "manual", Kind: KindManual, Reliability: 1, Expires: now},
		// Feeds cannot block protected ranges: the built-in allow entry wins.
		{Prefix: p("127.0.0.1/32"), Source: "manual", Kind: KindManual, Reliability: 1, Expires: h(1)},
	}
	es := Build(inds, now)
	check := func(cidr string, act dp.Action, exp time.Time) {
		t.Helper()
		e := entryFor(t, es, cidr)
		if e == nil || e.Action != act || (!exp.IsZero() && !e.Expires.Equal(exp)) {
			t.Errorf("%s: got %+v, want %s until %s", cidr, e, act, exp)
		}
	}
	check("198.51.100.1/32", dp.Score, h(5))
	check("198.51.100.2/32", dp.Block, h(3))
	check("203.0.113.0/24", dp.Block, h(24))
	check("198.51.100.3/32", dp.Score, h(4))
	check("198.51.100.4/32", dp.Allow, h(1))
	check("127.0.0.0/8", dp.Allow, time.Time{})
	if e := entryFor(t, es, "198.51.100.5/32"); e != nil {
		t.Errorf("expired indicator in snapshot: %+v", e)
	}
	if e := entryFor(t, es, "198.51.100.1/32"); e.Score != 50 {
		t.Errorf("score %d, want 50", e.Score)
	}
	// After the corroborating source expires, the address is only scored.
	later := Build(inds, h(3).Add(time.Second))
	if e := entryFor(t, later, "198.51.100.2/32"); e == nil || e.Action != dp.Score {
		t.Errorf("after corroboration lapsed: %+v", e)
	}
	// Deterministic: same input, same output; and the data plane accepts it.
	again := Build(inds, now)
	for i := range es {
		if es[i].CIDR != again[i].CIDR || es[i].Action != again[i].Action {
			t.Fatal("build is not deterministic")
		}
	}
	tb := tableOf(t, es)
	if v := tb.Lookup(netip.MustParseAddr("127.0.0.1"), now); v.Action != dp.Allow {
		t.Errorf("protected range lookup: %+v", v)
	}
}

func tableOf(t *testing.T, es []dp.Entry) *dp.Table {
	t.Helper()
	raw := `{"format":1,"version":"20261214T000000Z-000","generated":"2026-12-14T00:00:00Z","entries":[`
	for i, e := range es {
		if i > 0 {
			raw += ","
		}
		b, _ := json.Marshal(e)
		raw += string(b)
	}
	tb, err := dp.Parse([]byte(raw + "]}"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func TestParseFeeds(t *testing.T) {
	drop := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2a06:e480::/29","sblid":"SBL1","rir":"ripencc"}
{"type":"metadata","timestamp":1765700000,"size":2,"records":2,"copyright":"(c) 2026 The Spamhaus Project"}`
	ps, err := ParseFeed(FormatSpamhausDROP, []byte(drop))
	if err != nil || len(ps) != 2 || ps[0].String() != "1.10.16.0/20" {
		t.Fatalf("drop: %v %v", ps, err)
	}
	list := "# Tor exits\n185.220.101.1\n185.220.101.1\n2001:67c:e60:c0c:192:42:116:16 ; v6\n\n10.0.0.0/30 trailing\n"
	ps, err = ParseFeed(FormatIPList, []byte(list))
	if err != nil || len(ps) != 3 || ps[0].String() != "185.220.101.1/32" || ps[2].String() != "10.0.0.0/30" {
		t.Fatalf("ip list: %v %v", ps, err)
	}
	pj := `{"creationTime":"x","prefixes":[{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.64.0/27"}]}`
	if ps, err = ParseFeed(FormatPrefixesJSON, []byte(pj)); err != nil || len(ps) != 2 {
		t.Fatalf("prefixes: %v %v", ps, err)
	}
	for name, c := range map[string]struct{ f, body string }{
		"empty feed":   {FormatIPList, "# nothing\n"},
		"too wide v4":  {FormatIPList, "0.0.0.0/0\n"},
		"too wide v6":  {FormatIPList, "2000::/3\n"},
		"garbage":      {FormatIPList, "not-an-ip\n"},
		"bad json":     {FormatSpamhausDROP, "{"},
		"unknown kind": {"csv", "1.2.3.4"},
	} {
		if _, err := ParseFeed(c.f, []byte(c.body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if p, err := ParsePrefix("198.51.100.77/24"); err != nil || p.String() != "198.51.100.0/24" {
		t.Errorf("not canonicalised: %v %v", p, err)
	}
}

func TestFetcherRefusesNonPublicDestinations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("198.51.100.1\n")) }))
	defer srv.Close()
	strict := &Fetcher{AllowHTTP: true}
	for _, u := range []string{srv.URL, "http://169.254.169.254/latest/meta-data", "http://localhost:1/"} {
		if _, err := strict.Get(context.Background(), u); err == nil || !(errors.Is(err, ErrDestination) || strings.Contains(err.Error(), "not allowed")) {
			t.Errorf("%s: got %v, want a destination refusal", u, err)
		}
	}
	if err := (&Fetcher{}).CheckURL("http://example.org/feed"); err == nil {
		t.Error("plain http accepted without AllowHTTP")
	}
	lab := &Fetcher{AllowHTTP: true, AllowPrivate: true}
	body, err := lab.Get(context.Background(), srv.URL)
	if err != nil || string(body) != "198.51.100.1\n" {
		t.Fatalf("lab fetch: %q %v", body, err)
	}
	for _, a := range []string{"10.1.1.1", "192.168.0.1", "100.64.1.1", "::1", "fd00::1", "198.51.100.1"} {
		if Public(netip.MustParseAddr(a)) {
			t.Errorf("%s considered public", a)
		}
	}
	if !Public(netip.MustParseAddr("8.8.8.8")) {
		t.Error("8.8.8.8 not public")
	}
}
