package intel

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"time"

	dp "github.com/davielsant/waf_teledata/dataplane/intel"
)

// BlockThreshold is the reliability at which one source can block an address on its own. Below it,
// an address blocks only while two or more sources list it (threat model T-POI-1).
const BlockThreshold = 0.90

// Source kinds.
const (
	KindFeed   = "feed"
	KindManual = "manual"
	KindAllow  = "allow"
)

// Indicator is one active row of threat_indicators joined with its source.
type Indicator struct {
	Prefix      netip.Prefix
	Source      string
	Kind        string
	Reliability float64
	Expires     time.Time
	// Org is the owning organization of manual entries and automatic blocks ("" for feeds, which
	// apply to every site). The data plane applies an organization's entries to its sites only.
	Org string
}

type scoped struct {
	org string
	p   netip.Prefix
}

// protectedExpiry is a fixed far date so built-in entries never change the snapshot hash.
var protectedExpiry = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

// Protected ranges are never blocked, whatever the feeds say.
var Protected = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

type sourceSeen struct {
	rel     float64
	expires time.Time
}

// Build turns the active indicators into snapshot entries. Per prefix:
//   - allow sources (and the protected ranges) produce an allow entry, which wins in the data plane;
//   - otherwise the prefix blocks while a source with reliability >= BlockThreshold lists it, or two
//     or more sources do; the entry expires exactly when that stops being true;
//   - otherwise it is a score entry (combined reliability, 1-100) that expires with its last source.
//
// Entries are sorted, so equal input gives a byte-identical snapshot.
func Build(inds []Indicator, now time.Time) []dp.Entry {
	allow := map[scoped]map[string]time.Time{}
	other := map[scoped]map[string]sourceSeen{}
	for _, in := range inds {
		if !in.Expires.After(now) {
			continue
		}
		p := scoped{in.Org, in.Prefix.Masked()}
		if in.Kind == KindAllow {
			if allow[p] == nil {
				allow[p] = map[string]time.Time{}
			}
			if in.Expires.After(allow[p][in.Source]) {
				allow[p][in.Source] = in.Expires
			}
			continue
		}
		if other[p] == nil {
			other[p] = map[string]sourceSeen{}
		}
		if cur, ok := other[p][in.Source]; !ok || in.Expires.After(cur.expires) {
			other[p][in.Source] = sourceSeen{rel: in.Reliability, expires: in.Expires}
		}
	}
	for _, pp := range Protected {
		p := scoped{"", pp}
		if allow[p] == nil {
			allow[p] = map[string]time.Time{}
		}
		allow[p]["protected"] = protectedExpiry
	}

	var out []dp.Entry
	for p, srcs := range allow {
		e := dp.Entry{CIDR: p.p.String(), Action: dp.Allow, Org: p.org}
		for name, exp := range srcs {
			e.Sources = append(e.Sources, name)
			if exp.After(e.Expires) {
				e.Expires = exp
			}
		}
		slices.Sort(e.Sources)
		out = append(out, e)
	}
	for p, srcs := range other {
		if _, ok := allow[p]; ok {
			continue // the same prefix is allowlisted: one entry per prefix, allow wins
		}
		var names []string
		var high, last time.Time
		exps := make([]time.Time, 0, len(srcs))
		miss := 1.0
		for name, s := range srcs {
			names = append(names, name)
			exps = append(exps, s.expires)
			if s.rel >= BlockThreshold && s.expires.After(high) {
				high = s.expires
			}
			if s.expires.After(last) {
				last = s.expires
			}
			miss *= 1 - math.Min(math.Max(s.rel, 0), 1)
		}
		slices.Sort(names)
		blockUntil := high
		if len(exps) >= 2 {
			slices.SortFunc(exps, func(a, b time.Time) int { return b.Compare(a) })
			if exps[1].After(blockUntil) { // corroboration holds until the second-latest source expires
				blockUntil = exps[1]
			}
		}
		if blockUntil.After(now) {
			out = append(out, dp.Entry{CIDR: p.p.String(), Action: dp.Block, Expires: blockUntil, Sources: names, Org: p.org})
			continue
		}
		score := int(math.Round(100 * (1 - miss)))
		out = append(out, dp.Entry{CIDR: p.p.String(), Action: dp.Score, Score: max(1, min(100, score)), Expires: last, Sources: names, Org: p.org})
	}
	slices.SortFunc(out, func(a, b dp.Entry) int {
		if c := cmp.Compare(a.Org, b.Org); c != 0 {
			return c
		}
		pa, pb := netip.MustParsePrefix(a.CIDR), netip.MustParsePrefix(b.CIDR)
		if c := pa.Addr().Compare(pb.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(pa.Bits(), pb.Bits())
	})
	return out
}
