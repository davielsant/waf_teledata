// Package intel defines the threat-intelligence snapshot shipped to the data plane in signed intel
// bundles (ADR-0011) and the lookup the waf_intel module runs on every request.
//
// The control plane decides what blocks (source reliability, corroboration, allowlists); the data
// plane only matches addresses. Every entry carries its own expiry and the lookup ignores expired
// entries, so a stale snapshot (control plane down) can never keep an address blocked past its expiry.
package intel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SnapshotFile is the entry file of an intel bundle and the file the proxy reads.
const SnapshotFile = "snapshot.json"

// Format is the snapshot format version written by the control plane. Format 2 adds the optional
// per-organization scope of an entry (ADR-0015); format 1 snapshots (no scopes) are still read.
const Format = 2

// MaxEntries bounds a snapshot (memory on the proxy).
const MaxEntries = 500000

// Action of an entry. Allow wins over everything (protected ranges, verified crawlers, allowlists),
// then block, then score.
type Action string

const (
	Block Action = "block"
	Score Action = "score"
	Allow Action = "allow"
)

// Entry is one prefix of the snapshot.
type Entry struct {
	CIDR    string    `json:"cidr"`
	Action  Action    `json:"action"`
	Score   int       `json:"score,omitempty"` // 0-100, score entries only
	Expires time.Time `json:"expires"`
	Sources []string  `json:"sources,omitempty"`
	// Org limits the entry to the sites of one organization ("" = every site: feeds, protected ranges).
	Org string `json:"org,omitempty"`
}

// Snapshot is the content of snapshot.json.
type Snapshot struct {
	Format    int       `json:"format"`
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Entries   []Entry   `json:"entries"`
}

var (
	sourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	orgRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// key scopes a prefix: org "" is global.
type key struct {
	org string
	p   netip.Prefix
}

// Verdict is the result of a lookup.
type Verdict struct {
	Action  Action // "" when nothing matched
	Score   int
	CIDR    string
	Sources []string
}

type entry struct {
	action  Action
	score   int
	expires time.Time
	cidr    string
	sources []string
}

// Table is a parsed snapshot ready for lookups. It is immutable and safe for concurrent use.
type Table struct {
	Version string
	Entries int
	v4, v6  []int // prefix lengths present, most specific first
	m       map[key]entry
	allowBy map[string]bool // sources that contribute allow entries
}

// Parse decodes and validates a snapshot. Every prefix must be canonical (host bits zero).
func Parse(raw []byte) (*Table, error) {
	var s Snapshot
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse intel snapshot: %w", err)
	}
	if s.Format != 1 && s.Format != Format {
		return nil, fmt.Errorf("intel snapshot: unsupported format %d", s.Format)
	}
	if len(s.Entries) > MaxEntries {
		return nil, fmt.Errorf("intel snapshot: %d entries exceed the maximum %d", len(s.Entries), MaxEntries)
	}
	t := &Table{Version: s.Version, Entries: len(s.Entries), m: make(map[key]entry, len(s.Entries)), allowBy: map[string]bool{}}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for i, e := range s.Entries {
		p, err := netip.ParsePrefix(e.CIDR)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("intel snapshot: entry %d: invalid or non-canonical prefix %q", i, e.CIDR)
		}
		switch e.Action {
		case Block, Allow:
			if e.Score != 0 {
				return nil, fmt.Errorf("intel snapshot: entry %d: score only on score entries", i)
			}
		case Score:
			if e.Score < 1 || e.Score > 100 {
				return nil, fmt.Errorf("intel snapshot: entry %d: score must be 1-100", i)
			}
		default:
			return nil, fmt.Errorf("intel snapshot: entry %d: invalid action %q", i, e.Action)
		}
		if e.Expires.IsZero() {
			return nil, fmt.Errorf("intel snapshot: entry %d: expiry required", i)
		}
		for _, src := range e.Sources {
			if !sourceRE.MatchString(src) {
				return nil, fmt.Errorf("intel snapshot: entry %d: invalid source %q", i, src)
			}
		}
		if e.Org != "" && (s.Format < 2 || !orgRE.MatchString(e.Org)) {
			return nil, fmt.Errorf("intel snapshot: entry %d: invalid organization scope", i)
		}
		k := key{e.Org, p}
		if _, dup := t.m[k]; dup {
			return nil, fmt.Errorf("intel snapshot: duplicate prefix %s", p)
		}
		t.m[k] = entry{action: e.Action, score: e.Score, expires: e.Expires, cidr: p.String(), sources: e.Sources}
		if e.Action == Allow && e.Org == "" {
			for _, src := range e.Sources {
				t.allowBy[src] = true
			}
		}
		if p.Addr().Is4() {
			seen4[p.Bits()] = true
		} else {
			seen6[p.Bits()] = true
		}
	}
	for b := range seen4 {
		t.v4 = append(t.v4, b)
	}
	for b := range seen6 {
		t.v6 = append(t.v6, b)
	}
	slices.Sort(t.v4)
	slices.Reverse(t.v4)
	slices.Sort(t.v6)
	slices.Reverse(t.v6)
	return t, nil
}

// Lookup returns the verdict of the global entries for addr at time now (LookupOrg with no
// organization).
func (t *Table) Lookup(addr netip.Addr, now time.Time) Verdict { return t.LookupOrg(addr, "", now) }

// LookupOrg returns the verdict for addr on a site of organization org: global entries and that
// organization's entries together; allow wins, then the most specific block, then the highest score.
// Another organization's entries never apply. Expired entries are ignored. A nil table matches nothing.
func (t *Table) LookupOrg(addr netip.Addr, org string, now time.Time) Verdict {
	if t == nil || !addr.IsValid() {
		return Verdict{}
	}
	addr = addr.Unmap()
	lens := t.v6
	if addr.Is4() {
		lens = t.v4
	}
	var best Verdict
	for _, bits := range lens {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		scopes := []string{""}
		if org != "" {
			scopes = append(scopes, org)
		}
		for _, sc := range scopes {
			e, ok := t.m[key{sc, p}]
			if !ok || !now.Before(e.expires) {
				continue
			}
			switch e.action {
			case Allow:
				return Verdict{Action: Allow, CIDR: e.cidr, Sources: e.sources}
			case Block:
				if best.Action != Block { // most specific block wins
					best = Verdict{Action: Block, CIDR: e.cidr, Sources: e.sources}
				}
			case Score:
				if best.Action == "" || (best.Action == Score && e.score > best.Score) {
					best = Verdict{Action: Score, Score: e.score, CIDR: e.cidr, Sources: e.sources}
				}
			}
		}
	}
	return best
}

// AllowedBy reports whether an unexpired allow entry from a source whose name starts with
// sourcePrefix covers addr (verified crawler ranges: "googlebot", "bingbot", ...).
func (t *Table) AllowedBy(addr netip.Addr, now time.Time, sourcePrefix string) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	lens := t.v6
	if addr.Is4() {
		lens = t.v4
	}
	for _, bits := range lens {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		e, ok := t.m[key{"", p}] // crawler ranges are global
		if !ok || e.action != Allow || !now.Before(e.expires) {
			continue
		}
		for _, s := range e.sources {
			if strings.HasPrefix(s, sourcePrefix) {
				return true
			}
		}
	}
	return false
}

// HasRanges reports whether the snapshot holds allow entries from a source whose name starts with
// sourcePrefix, i.e. whether a claimed crawler can be verified at all.
func (t *Table) HasRanges(sourcePrefix string) bool {
	if t == nil {
		return false
	}
	for s := range t.allowBy {
		if strings.HasPrefix(s, sourcePrefix) {
			return true
		}
	}
	return false
}

// Crawler is a search-engine crawler identified by its User-Agent token and verified by the
// published address ranges loaded as allow sources named after it.
type Crawler struct {
	Token  string // case-insensitive User-Agent substring
	Source string // allow-source name prefix holding its ranges
}

// Crawlers lists the crawlers that are verified by address range.
var Crawlers = []Crawler{{Token: "googlebot", Source: "googlebot"}, {Token: "bingbot", Source: "bingbot"}}

// ClaimedCrawler returns the crawler a User-Agent claims to be, if any.
func ClaimedCrawler(ua string) (Crawler, bool) {
	l := strings.ToLower(ua)
	for _, c := range Crawlers {
		if strings.Contains(l, c.Token) {
			return c, true
		}
	}
	return Crawler{}, false
}
