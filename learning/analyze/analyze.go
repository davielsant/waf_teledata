// Package analyze turns redacted security events into candidate rules (ADR-0013): it classifies
// events and sources, clusters them and renders SecLang from fixed templates. Everything here is
// deterministic: the same events give the same candidates, in the same order.
package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/rulelint"
)

// CRS detection rules: the only rules an exclusion may touch (as for human exclusions in sitecfg).
const (
	DetectionMin = rulelint.DetectionMin
	DetectionMax = rulelint.DetectionMax
)

// Kinds of candidates.
const (
	KindExclusion    = rulelint.KindExclusion
	KindVirtualPatch = rulelint.KindVirtualPatch
)

// Event is the part of a stored security event the engine uses. Events are redacted at the source:
// no bodies, no cookies, sensitive query values masked, matched data capped.
type Event struct {
	ID        string
	TS        time.Time
	Site      string
	Method    string
	URI       string
	UserAgent string
	SrcIP     string
	Engine    string // On | DetectionOnly (Coraza), waf_intel, waf_behavior
	Anomaly   int
	Rules     []Rule
}

// Rule is one matched rule of an event (security_events.detail.rules).
type Rule struct {
	ID   int      `json:"id"`
	Msg  string   `json:"msg"`
	Data string   `json:"data"`
	Tags []string `json:"tags"`
}

// Config holds the thresholds of one analysis.
type Config struct {
	MinSources      int     // distinct benign sources for an exclusion (default 5)
	MinValues       int     // distinct matched values for an exclusion (default 3)
	MaxFlaggedShare float64 // flagged sources among all sources of an exclusion cluster (default 0.10)
	PatchMinSources int     // distinct attack sources for a virtual patch (default 3)
	PatchCoverage   float64 // share of samples containing the word sequence (default 0.80)
	MaxSamples      int     // samples kept per candidate (default 50)
	MaxCandidates   int     // candidates per analysis (default 50)
}

// Normalize fills defaults.
func (c *Config) Normalize() {
	if c.MinSources <= 0 {
		c.MinSources = 5
	}
	if c.MinValues <= 0 {
		c.MinValues = 3
	}
	if c.MaxFlaggedShare <= 0 {
		c.MaxFlaggedShare = 0.10
	}
	if c.PatchMinSources <= 0 {
		c.PatchMinSources = 3
	}
	if c.PatchCoverage <= 0 {
		c.PatchCoverage = 0.80
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = 50
	}
	if c.MaxCandidates <= 0 {
		c.MaxCandidates = 50
	}
}

// Sample is a request rebuilt from an event for replay.
type Sample struct {
	EventID   string `json:"event_id"`
	SrcIP     string `json:"-"`
	Method    string `json:"method"`
	URI       string `json:"uri"`
	Body      string `json:"body,omitempty"` // form body when the matched argument was not in the query
	UserAgent string `json:"user_agent,omitempty"`
	Value     string `json:"-"`
}

// Evidence summarises a cluster for reviewers (stored as candidate_rules.evidence).
type Evidence struct {
	Target         string    `json:"target"`
	RuleID         int       `json:"rule_id,omitempty"`  // exclusion
	Category       string    `json:"category,omitempty"` // virtual patch
	PathTemplate   string    `json:"path_template"`
	RuleMsg        string    `json:"rule_msg,omitempty"`
	Events         int       `json:"events"`
	Sources        int       `json:"sources"`
	BenignSources  int       `json:"benign_sources,omitempty"`
	FlaggedSources int       `json:"flagged_sources"`
	DistinctValues int       `json:"distinct_values"`
	Reports        int       `json:"fp_reports"`
	Coverage       float64   `json:"coverage,omitempty"`
	First          time.Time `json:"first_seen"`
	Last           time.Time `json:"last_seen"`
	SampleEventIDs []string  `json:"sample_event_ids"`
	Location       string    `json:"location"` // query | body: where corpus values are injected
	SamplePath     string    `json:"sample_path"`
}

// Candidate is one proposed rule before an ID is assigned.
type Candidate struct {
	Kind       string
	Site       string
	Scope      string // literal path or path prefix
	Exact      bool   // Scope is a whole path (@streq), otherwise a prefix (@beginsWith)
	RuleID     int    // exclusion: the CRS rule
	Target     string // ARGS:name or ARGS_NAMES:name
	Category   string // virtual patch: attack family (CRS attack-* tag)
	Words      []string
	Samples    []Sample
	Evidence   Evidence
	Confidence float64
	Title      string
	Rationale  string
}

// Fingerprint identifies what a candidate is about (not its exact SecLang): kind, site, path
// template, rule and target. Rules keep their ID and gain versions under one fingerprint.
func (c Candidate) Fingerprint() string {
	h := sha256.Sum256([]byte(strings.Join([]string{c.Kind, c.Site, c.Evidence.PathTemplate, fmt.Sprint(c.RuleID), c.Target, c.Category}, "\x1f")))
	return hex.EncodeToString(h[:])
}

// Pattern is the virtual patch's regular expression (applied after urlDecodeUni and lowercase).
func (c Candidate) Pattern() string {
	return strings.Join(c.Words, "[^a-z0-9]{1,10}")
}

var (
	dataRE     = regexp.MustCompile(`(?s)^Matched Data: .*? found within (ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES):([A-Za-z0-9_.-]{1,64}): (.*)$`)
	pathRE     = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	numSeg     = regexp.MustCompile(`^[0-9]+$`)
	hexSeg     = regexp.MustCompile(`^[0-9a-fA-F]{12,}$`)
	uuidSeg    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	categoryRE = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	wordRE     = regexp.MustCompile(`[a-z0-9]+`)
	letterRE   = regexp.MustCompile(`[a-z]`)
)

// match is the parsed CRS log data of one rule: where it matched and the (transformed) value.
type match struct {
	rule     int
	msg      string
	names    bool   // ARGS_NAMES family
	location string // query, body or "" (ARGS: either)
	name     string
	value    string
	category string
}

func (m match) target() string {
	if m.names {
		return "ARGS_NAMES:" + m.name
	}
	return "ARGS:" + m.name
}

func parseMatch(r Rule) (match, bool) {
	if r.ID < DetectionMin || r.ID > DetectionMax {
		return match{}, false
	}
	sm := dataRE.FindStringSubmatch(r.Data)
	if sm == nil {
		return match{}, false
	}
	m := match{rule: r.ID, msg: r.Msg, name: sm[2], value: sm[3], names: strings.HasSuffix(sm[1], "_NAMES")}
	switch {
	case strings.HasPrefix(sm[1], "ARGS_GET"):
		m.location = "query"
	case strings.HasPrefix(sm[1], "ARGS_POST"):
		m.location = "body"
	}
	for _, t := range r.Tags {
		if c, ok := strings.CutPrefix(t, "attack-"); ok && categoryRE.MatchString(c) {
			m.category = c
			break
		}
	}
	return m, true
}

func isCoraza(e *Event) bool { return e.Engine == "On" || e.Engine == "DetectionOnly" }

func detectionRules(e *Event) int {
	seen := map[int]bool{}
	for _, r := range e.Rules {
		if r.ID >= DetectionMin && r.ID <= DetectionMax {
			seen[r.ID] = true
		}
	}
	return len(seen)
}

// FlaggedSources are addresses with reputation, bot, rate-limit or brute-force events, or with
// attack-like Coraza events (two or more detection rules, or an anomaly score of 10 or more).
func FlaggedSources(events []Event) map[string]bool {
	f := map[string]bool{}
	for i := range events {
		e := &events[i]
		if e.SrcIP == "" {
			continue
		}
		if !isCoraza(e) || detectionRules(e) >= 2 || e.Anomaly >= 10 {
			f[e.SrcIP] = true
		}
	}
	return f
}

// Template replaces numeric, long hexadecimal and UUID path segments with "*".
func Template(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if numSeg.MatchString(s) || hexSeg.MatchString(s) || uuidSeg.MatchString(s) {
			segs[i] = "*"
		}
	}
	return strings.Join(segs, "/")
}

// scope is the literal part of a template: the whole path, or the prefix before the first "*".
func scope(tmpl string) (string, bool) {
	i := strings.Index(tmpl, "*")
	if i < 0 {
		return tmpl, true
	}
	return tmpl[:i], false
}

// buildSample rebuilds the request: the event's URI when the argument is in its query, otherwise a
// form body holding the matched value. Redacted values cannot be replayed.
func buildSample(e *Event, m match) (Sample, string, bool) {
	s := Sample{EventID: e.ID, SrcIP: e.SrcIP, Method: e.Method, URI: e.URI, UserAgent: e.UserAgent, Value: m.value}
	_, rawQuery, _ := strings.Cut(e.URI, "?")
	q, err := url.ParseQuery(rawQuery)
	inQuery := err == nil && m.location != "body"
	if inQuery {
		_, inQuery = q[m.name]
	}
	if inQuery {
		return s, "query", true
	}
	if m.names {
		s.Body = url.QueryEscape(m.name) + "=1"
	} else {
		if m.value == "" || strings.Contains(m.value, "[REDACTED]") {
			return Sample{}, "", false
		}
		s.Body = url.QueryEscape(m.name) + "=" + url.QueryEscape(m.value)
	}
	s.Method = "POST"
	return s, "body", true
}

type entry struct {
	ev       *Event
	sample   Sample
	location string
	benign   bool
	msg      string
}

type bucket struct {
	site, tmpl, target, category string
	rule                         int
	entries                      []entry
}

// Analyze clusters events into candidates. reported holds event IDs operators reported as false
// positives; sites lists the sites that inspect traffic (others are ignored).
func Analyze(events []Event, reported map[string]bool, sites map[string]bool, cfg Config) []Candidate {
	cfg.Normalize()
	sorted := append([]Event(nil), events...)
	sort.Slice(sorted, func(i, j int) bool {
		if !sorted[i].TS.Equal(sorted[j].TS) {
			return sorted[i].TS.Before(sorted[j].TS)
		}
		return sorted[i].ID < sorted[j].ID
	})
	flagged := FlaggedSources(sorted)
	excl := map[string]*bucket{}
	patch := map[string]*bucket{}
	add := func(m map[string]*bucket, key string, b bucket, en entry) {
		if m[key] == nil {
			nb := b
			m[key] = &nb
		}
		m[key].entries = append(m[key].entries, en)
	}
	for i := range sorted {
		e := &sorted[i]
		if !isCoraza(e) || !sites[e.Site] || e.SrcIP == "" {
			continue
		}
		path, _, _ := strings.Cut(e.URI, "?")
		if !pathRE.MatchString(path) {
			continue // cannot be scoped safely in SecLang
		}
		tmpl := Template(path)
		det := detectionRules(e)
		attackLike := det >= 2 || e.Anomaly >= 10 || flagged[e.SrcIP]
		patched := map[string]bool{}
		for _, r := range e.Rules {
			m, ok := parseMatch(r)
			if !ok {
				continue
			}
			s, loc, ok := buildSample(e, m)
			if !ok {
				continue
			}
			en := entry{ev: e, sample: s, location: loc, benign: !attackLike && det == 1, msg: m.msg}
			add(excl, strings.Join([]string{e.Site, tmpl, fmt.Sprint(m.rule), m.target()}, "\x1f"),
				bucket{site: e.Site, tmpl: tmpl, rule: m.rule, target: m.target()}, en)
			pk := strings.Join([]string{e.Site, tmpl, m.target(), m.category}, "\x1f")
			if attackLike && !m.names && m.category != "" && !patched[pk] {
				patched[pk] = true
				add(patch, pk, bucket{site: e.Site, tmpl: tmpl, target: m.target(), category: m.category}, en)
			}
		}
	}
	var out []Candidate
	for _, b := range excl {
		if c, ok := exclusionCandidate(b, flagged, reported, cfg); ok {
			out = append(out, c)
		}
	}
	for _, b := range patch {
		if c, ok := patchCandidate(b, cfg); ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Evidence.Events != out[j].Evidence.Events {
			return out[i].Evidence.Events > out[j].Evidence.Events
		}
		return out[i].Fingerprint() < out[j].Fingerprint()
	})
	if len(out) > cfg.MaxCandidates {
		out = out[:cfg.MaxCandidates]
	}
	return out
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func clamp01(f float64) float64 { return math.Max(0, math.Min(1, f)) }

// common fills the evidence shared by both kinds from the chosen entries.
func common(b *bucket, chosen []entry, cfg Config) (Evidence, []Sample) {
	ev := Evidence{Target: b.target, RuleID: b.rule, Category: b.category, PathTemplate: b.tmpl, Events: len(chosen)}
	srcs, vals, locs := map[string]bool{}, map[string]bool{}, map[string]int{}
	for i, en := range chosen {
		srcs[en.ev.SrcIP] = true
		vals[en.sample.Value] = true
		locs[en.location]++
		if i == 0 || en.ev.TS.Before(ev.First) {
			ev.First = en.ev.TS
		}
		if en.ev.TS.After(ev.Last) {
			ev.Last = en.ev.TS
		}
	}
	ev.Sources, ev.DistinctValues = len(srcs), len(vals)
	ev.Location = "query"
	if locs["body"] > locs["query"] {
		ev.Location = "body"
	}
	// Samples: one per distinct request, oldest first, bounded.
	seen := map[string]bool{}
	var samples []Sample
	for _, en := range chosen {
		k := en.sample.Method + " " + en.sample.URI + " " + en.sample.Body
		if seen[k] {
			continue
		}
		seen[k] = true
		samples = append(samples, en.sample)
		ev.SampleEventIDs = append(ev.SampleEventIDs, en.sample.EventID)
		if len(samples) == cfg.MaxSamples {
			break
		}
	}
	p, _, _ := strings.Cut(samples[0].URI, "?")
	ev.SamplePath = p
	return ev, samples
}

func exclusionCandidate(b *bucket, flagged, reported map[string]bool, cfg Config) (Candidate, bool) {
	var benign []entry
	all, flaggedSrc := map[string]bool{}, map[string]bool{}
	reports := 0
	for _, en := range b.entries {
		all[en.ev.SrcIP] = true
		if flagged[en.ev.SrcIP] {
			flaggedSrc[en.ev.SrcIP] = true
		}
		if en.benign {
			benign = append(benign, en)
			if reported[en.ev.ID] {
				reports++
			}
		}
	}
	if len(benign) == 0 || len(all) == 0 {
		return Candidate{}, false
	}
	share := float64(len(flaggedSrc)) / float64(len(all))
	ev, samples := common(b, benign, cfg)
	ev.BenignSources, ev.FlaggedSources, ev.Reports = ev.Sources, len(flaggedSrc), reports
	ev.Sources = len(all)
	ev.RuleMsg = benign[0].msg
	minSources, minValues := cfg.MinSources, cfg.MinValues
	if reports > 0 { // an operator already judged one of these events
		minSources, minValues = 1, 1
	}
	if ev.BenignSources < minSources || ev.DistinctValues < minValues || share > cfg.MaxFlaggedShare {
		return Candidate{}, false
	}
	sc, exact := scope(b.tmpl)
	conf := 0.4*clamp01(float64(ev.BenignSources)/20) + 0.3*(1-share) + 0.2*clamp01(float64(ev.DistinctValues)/10)
	if reports > 0 {
		conf += 0.1
	}
	c := Candidate{Kind: KindExclusion, Site: b.site, Scope: sc, Exact: exact, RuleID: b.rule, Target: b.target,
		Samples: samples, Evidence: ev, Confidence: round2(clamp01(conf))}
	c.Title = fmt.Sprintf("Exclude %s from CRS rule %d under %s", b.target, b.rule, b.tmpl)
	c.Rationale = fmt.Sprintf("CRS rule %d (%s) matched %s under %s in %d requests from %d sources. In those requests it was the only "+
		"detection rule, and none of the sources were flagged elsewhere (%d of %d sources at this target are flagged). "+
		"%d distinct values; %d operator false-positive reports.",
		b.rule, ev.RuleMsg, b.target, b.tmpl, ev.Events, ev.BenignSources, ev.FlaggedSources, ev.Sources, ev.DistinctValues, reports)
	return c, true
}

// words returns the sequences of 2-4 words of v separated by 1-10 non-alphanumeric characters.
func wordSequences(v string) map[string]bool {
	v = strings.ToLower(v)
	locs := wordRE.FindAllStringIndex(v, -1)
	out := map[string]bool{}
	for i := range locs {
		ws := []string{v[locs[i][0]:locs[i][1]]}
		for j := i + 1; j < len(locs) && len(ws) < 4; j++ {
			gap := locs[j][0] - locs[j-1][1]
			if gap < 1 || gap > 10 {
				break
			}
			ws = append(ws, v[locs[j][0]:locs[j][1]])
			out[strings.Join(ws, " ")] = true
		}
	}
	return out
}

func usable(seq string) bool {
	ws := strings.Fields(seq)
	long := false
	for _, w := range ws {
		if len(w) >= 3 && letterRE.MatchString(w) {
			long = true
		}
	}
	return long && len(letterRE.FindAllString(seq, -1)) >= 6
}

func patchCandidate(b *bucket, cfg Config) (Candidate, bool) {
	ev, samples := common(b, b.entries, cfg)
	if ev.Sources < cfg.PatchMinSources || len(b.entries) < 3 {
		return Candidate{}, false
	}
	counts := map[string]int{}
	for _, en := range b.entries {
		for s := range wordSequences(en.sample.Value) {
			counts[s]++
		}
	}
	best, bestCov := "", 0.0
	for s, n := range counts {
		cov := float64(n) / float64(len(b.entries))
		if cov < cfg.PatchCoverage || !usable(s) {
			continue
		}
		if best == "" || cov > bestCov || (cov == bestCov && better(s, best)) {
			best, bestCov = s, cov
		}
	}
	if best == "" {
		return Candidate{}, false
	}
	ev.Coverage = round2(bestCov)
	sc, exact := scope(b.tmpl)
	conf := 0.4*clamp01(float64(ev.Sources)/20) + 0.4*bestCov + 0.2*clamp01(float64(ev.Events)/50)
	c := Candidate{Kind: KindVirtualPatch, Site: b.site, Scope: sc, Exact: exact, Target: b.target, Category: b.category,
		Words: strings.Fields(best), Samples: samples, Evidence: ev, Confidence: round2(clamp01(conf))}
	c.Title = fmt.Sprintf("Virtual patch: %s at %s under %s", b.category, b.target, b.tmpl)
	c.Rationale = fmt.Sprintf("%d attack-like requests (%s) from %d sources hit %s under %s. %.0f%% of the matched values contain "+
		"the word sequence %q.", ev.Events, b.category, ev.Sources, b.target, b.tmpl, bestCov*100, best)
	return c, true
}

// better orders equally covering sequences: more words, then longer, then alphabetical.
func better(a, b string) bool {
	na, nb := len(strings.Fields(a)), len(strings.Fields(b))
	if na != nb {
		return na > nb
	}
	if len(a) != len(b) {
		return len(a) > len(b)
	}
	return a < b
}

// Rebuild restores a stored candidate's samples from its events, in the stored order, so a replay
// can be repeated from the database alone. Events no longer stored are skipped.
func Rebuild(c *Candidate, events map[string]Event) {
	c.Samples = nil
	for _, id := range c.Evidence.SampleEventIDs {
		e, ok := events[id]
		if !ok {
			continue
		}
		for _, r := range e.Rules {
			m, ok := parseMatch(r)
			if !ok || m.target() != c.Target || (c.RuleID != 0 && m.rule != c.RuleID) || (c.Category != "" && m.category != c.Category) {
				continue
			}
			if s, _, ok := buildSample(&e, m); ok {
				c.Samples = append(c.Samples, s)
				break
			}
		}
	}
}
