// Package replay evaluates a candidate rule with the data plane's own engine (ADR-0013): Coraza v3,
// the @rx engine selected by WAF_RX_ENGINE (RE2 in the image, as in the proxy), the pinned CRS and
// the site's directives rendered by the same template as the signed bundle. Each request is run
// without the candidate ("before") and with it ("after").
//
// Counts are reproducible: the same inputs (candidate, samples, corpora, CRS, own rules, site
// directives; summarised in InputsSHA256) give the same results. Timing is measured separately and
// varies between runs.
package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"

	"github.com/davielsant/waf_teledata/dataplane/publish"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
	"github.com/davielsant/waf_teledata/learning/analyze"
	"github.com/davielsant/waf_teledata/learning/corpus"
)

// Env locates the files the proxy image loads.
type Env struct {
	CRSDir      string // CRS root, as in the proxy image (/etc/caddy/crs)
	CRSVersion  string // recorded with the metrics
	Recommended string // coraza.conf-recommended
	CustomRules string // own rule files (*.conf) shipped in every bundle
	WorkDir     string // scratch space for the per-replay bundle layout
}

// Input is one candidate to replay.
type Input struct {
	Site      sitecfg.Site
	Candidate analyze.Candidate
	ID        int
	SecLang   string
	Legit     corpus.Corpus
	Attacks   corpus.Corpus
}

// SetMetrics counts one request set. Before = blocked without the candidate. After = blocked with
// it (exclusion), or matched by the candidate alone (virtual patch).
type SetMetrics struct {
	Total  int `json:"total"`
	Before int `json:"before"`
	After  int `json:"after"`
	Passed int `json:"passed"`
	Failed int `json:"failed"`
}

// Metrics are the reproducible results.
type Metrics struct {
	Kind          string      `json:"kind"`
	Cluster       SetMetrics  `json:"cluster"`
	Legit         SetMetrics  `json:"legit"`
	Attack        *SetMetrics `json:"attack,omitempty"`
	Regressions   int         `json:"attack_regressions"`
	CRSVersion    string      `json:"crs_version"`
	RxEngine      string      `json:"rx_engine"`
	LegitCorpus   string      `json:"legit_corpus"`
	AttackCorpus  string      `json:"attack_corpus"`
	InputsSHA256  string      `json:"inputs_sha256"`
	CostMeasured  *Cost       `json:"cost_measured,omitempty"` // not part of the reproducible counts
	GatePassed    bool        `json:"gate_passed"`
	GateReasons   []string    `json:"gate_reasons,omitempty"`
	FPRisk        string      `json:"fp_risk"`
	NotReplayable int         `json:"not_replayable,omitempty"`
}

// Cost is the measured inspection time per request.
type Cost struct {
	BeforeMicros float64 `json:"before_us_per_request"`
	AfterMicros  float64 `json:"after_us_per_request"`
}

// Test is one replayed request (stored as candidate_rule_tests).
type Test struct {
	Kind     string `json:"kind"` // cluster | legit | attack
	InputRef string `json:"input_ref"`
	Request  string `json:"request"`
	Expected string `json:"expected"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Passed   bool   `json:"passed"`
}

type request struct {
	kind, ref string
	s         analyze.Sample
}

type outcome struct {
	blocked bool
	matched map[int]bool
}

// Run replays the candidate. An error means the replay itself could not run (environment); a
// candidate Coraza refuses is reported as a failed gate, not an error.
func Run(env Env, in Input) (Metrics, []Test, error) {
	m := Metrics{Kind: in.Candidate.Kind, CRSVersion: env.CRSVersion, RxEngine: rxEngine(),
		LegitCorpus: in.Legit.Version, AttackCorpus: in.Attacks.Version}
	dir, err := os.MkdirTemp(env.WorkDir, "replay-")
	if err != nil {
		return m, nil, fmt.Errorf("replay workdir: %w", err)
	}
	defer os.RemoveAll(dir)
	own, err := ownRules(env.CustomRules)
	if err != nil {
		return m, nil, err
	}
	gen := publish.GeneratedRule{Site: in.Site.Name, ID: in.ID, Kind: in.Candidate.Kind, Version: 1, SecLang: in.SecLang}
	before, err := layout(env, filepath.Join(dir, "before"), in.Site, own, nil)
	if err != nil {
		return m, nil, err
	}
	var after string
	if in.Candidate.Kind == analyze.KindExclusion {
		after, err = layout(env, filepath.Join(dir, "after"), in.Site, own, []publish.GeneratedRule{gen})
	} else {
		after, err = isolated(env, filepath.Join(dir, "after"), in.SecLang)
	}
	if err != nil {
		return m, nil, err
	}
	reqs := requests(in)
	m.InputsSHA256 = digest(in, own, normalize(before, dir), normalize(after, dir), env, reqs)
	m.NotReplayable = len(in.Candidate.Evidence.SampleEventIDs) - len(in.Candidate.Samples)

	wafBefore, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(before))
	if err != nil {
		return m, nil, fmt.Errorf("site %s directives do not load in replay: %w", in.Site.Name, err)
	}
	wafAfter, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(after))
	if err != nil {
		m.GateReasons = []string{"Coraza refused the rule: " + err.Error()}
		m.FPRisk = "not evaluated"
		return m, nil, nil
	}
	host := "replay.invalid"
	if len(in.Site.Hosts) > 0 {
		host = in.Site.Hosts[0]
	}
	var tests []Test
	var tBefore, tAfter time.Duration
	for _, r := range reqs {
		t0 := time.Now()
		ob := evaluate(wafBefore, host, r.s)
		t1 := time.Now()
		oa := evaluate(wafAfter, host, r.s)
		tBefore += t1.Sub(t0)
		tAfter += time.Since(t1)
		tests = append(tests, judge(in, &m, r, ob, oa))
	}
	if len(reqs) > 0 {
		m.CostMeasured = &Cost{BeforeMicros: micros(tBefore, len(reqs)), AfterMicros: micros(tAfter, len(reqs))}
	}
	gate(in, &m)
	return m, tests, nil
}

func micros(d time.Duration, n int) float64 {
	return float64(d.Microseconds()*100/int64(n)) / 100
}

func rxEngine() string {
	if e := os.Getenv("WAF_RX_ENGINE"); e != "" {
		return e
	}
	return "go"
}

func ownRules(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("own rules: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".conf" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("own rules: %w", err)
		}
		out[e.Name()] = b
	}
	return out, nil
}

// layout writes the bundle's rule layout for one site and returns its directives (engine On).
func layout(env Env, dir string, site sitecfg.Site, own map[string][]byte, gen []publish.GeneratedRule) (string, error) {
	files := map[string][]byte{}
	for n, b := range own {
		files["rules/"+n] = b
	}
	if len(own) == 0 {
		files["rules/000-empty.conf"] = []byte("# no own rules\n")
	}
	siteFiles, err := publish.SiteRuleFiles(&sitecfg.Config{Sites: []sitecfg.Site{site}}, gen)
	if err != nil {
		return "", err
	}
	for n, b := range siteFiles {
		files[n] = b
	}
	for n, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return "", err
		}
	}
	return sitecfg.CorazaDirectives(site, sitecfg.DirectiveOptions{BundleDir: dir, Recommended: env.Recommended, CRSDir: env.CRSDir, Replay: true})
}

// isolated loads only the request-processing basics and the candidate: a virtual patch is measured
// on its own, since CRS may interrupt a request before the candidate is evaluated.
func isolated(env Env, dir, seclang string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "candidate.conf")
	if err := os.WriteFile(p, []byte(seclang+"\n"), 0o644); err != nil {
		return "", err
	}
	return strings.Join([]string{"Include " + env.Recommended, "SecRuleEngine On", "SecResponseBodyAccess Off",
		"SecAuditEngine Off", "Include " + p}, "\n"), nil
}

func normalize(directives, dir string) string { return strings.ReplaceAll(directives, dir, "/replay") }

// requests returns the cluster samples and, at the candidate's target and path, the corpus values.
func requests(in Input) []request {
	var out []request
	for _, s := range in.Candidate.Samples {
		out = append(out, request{kind: "cluster", ref: s.EventID, s: s})
	}
	if strings.HasPrefix(in.Candidate.Target, "ARGS_NAMES:") {
		return out // a name target has one value: its own name
	}
	name := strings.TrimPrefix(in.Candidate.Target, "ARGS:")
	inject := func(v string) analyze.Sample {
		ev := in.Candidate.Evidence
		if ev.Location == "body" {
			return analyze.Sample{Method: "POST", URI: ev.SamplePath, Body: url.QueryEscape(name) + "=" + url.QueryEscape(v)}
		}
		return analyze.Sample{Method: "GET", URI: ev.SamplePath + "?" + url.QueryEscape(name) + "=" + url.QueryEscape(v)}
	}
	for _, v := range in.Legit.Values {
		out = append(out, request{kind: "legit", ref: v.ID, s: inject(v.Value)})
	}
	if in.Candidate.Kind == analyze.KindExclusion {
		for _, v := range in.Attacks.Values {
			out = append(out, request{kind: "attack", ref: v.ID, s: inject(v.Value)})
		}
	}
	return out
}

func digest(in Input, own map[string][]byte, before, after string, env Env, reqs []request) string {
	names := make([]string, 0, len(own))
	for n := range own {
		names = append(names, n)
	}
	sort.Strings(names)
	ownSums := make([]string, 0, len(names))
	for _, n := range names {
		s := sha256.Sum256(own[n])
		ownSums = append(ownSums, n+":"+hex.EncodeToString(s[:]))
	}
	type req struct{ Kind, Ref, Method, URI, Body, UA string }
	rs := make([]req, 0, len(reqs))
	for _, r := range reqs {
		rs = append(rs, req{r.kind, r.ref, r.s.Method, r.s.URI, r.s.Body, r.s.UserAgent})
	}
	b, _ := json.Marshal(struct {
		SecLang, Before, After, CRS, Rx, Legit, Attacks string
		Own                                             []string
		Requests                                        []req
	}{in.SecLang, before, after, env.CRSVersion, rxEngine(), in.Legit.SHA256, in.Attacks.SHA256, ownSums, rs})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func evaluate(waf coraza.WAF, host string, s analyze.Sample) outcome {
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	method := s.Method
	if method == "" {
		method = "GET"
	}
	ua := s.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
	}
	tx.ProcessConnection("203.0.113.10", 41000, "10.0.0.10", 443)
	tx.ProcessURI(s.URI, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	tx.AddRequestHeader("User-Agent", ua)
	tx.AddRequestHeader("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	tx.AddRequestHeader("Accept-Language", "en-US,en;q=0.9")
	if s.Body != "" {
		tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
		tx.AddRequestHeader("Content-Length", fmt.Sprint(len(s.Body)))
	}
	o := outcome{matched: map[int]bool{}}
	collect := func() {
		for _, mr := range tx.MatchedRules() {
			o.matched[mr.Rule().ID()] = true
		}
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		o.blocked = true
		collect()
		return o
	}
	if s.Body != "" {
		if it, _, err := tx.WriteRequestBody([]byte(s.Body)); it != nil || err != nil {
			o.blocked = true
			collect()
			return o
		}
	}
	it, err := tx.ProcessRequestBody()
	o.blocked = it != nil || err != nil
	collect()
	return o
}

func describe(s analyze.Sample) string {
	d := s.Method + " " + s.URI
	if s.Body != "" {
		d += " body: " + s.Body
	}
	if len(d) > 2000 {
		d = d[:2000]
	}
	return d
}

func word(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func judge(in Input, m *Metrics, r request, ob, oa outcome) Test {
	t := Test{Kind: r.kind, InputRef: r.ref, Request: describe(r.s), Before: word(ob.blocked, "blocked", "allowed")}
	set := &m.Cluster
	switch r.kind {
	case "legit":
		set = &m.Legit
	case "attack":
		if m.Attack == nil {
			m.Attack = &SetMetrics{}
		}
		set = m.Attack
	}
	set.Total++
	if ob.blocked {
		set.Before++
	}
	if in.Candidate.Kind == analyze.KindExclusion {
		t.After = word(oa.blocked, "blocked", "allowed")
		if oa.blocked {
			set.After++
		}
		switch r.kind {
		case "cluster":
			t.Expected, t.Passed = "allowed", !oa.blocked
		case "legit":
			t.Expected, t.Passed = "allowed", !oa.blocked
		case "attack":
			t.Expected = "blocked"
			t.Passed = !(ob.blocked && !oa.blocked) // a regression: blocked before, not after
			if !t.Passed {
				m.Regressions++
			}
		}
	} else {
		hit := oa.blocked && oa.matched[in.ID]
		t.After = word(hit, "matched", "not matched")
		if hit {
			set.After++
		}
		switch r.kind {
		case "cluster":
			t.Expected, t.Passed = "matched", hit
		case "legit":
			t.Expected, t.Passed = "not matched", !hit
		}
	}
	if t.Passed {
		set.Passed++
	} else {
		set.Failed++
	}
	return t
}

// gate decides whether the candidate is offered for approval, and states the risk for reviewers.
func gate(in Input, m *Metrics) {
	c := in.Candidate
	var reasons []string
	if c.Kind == analyze.KindExclusion {
		if m.Cluster.Before == 0 {
			reasons = append(reasons, "none of the observed requests is blocked in replay (not reproducible)")
		} else if m.Cluster.After > 0 {
			reasons = append(reasons, fmt.Sprintf("%d of %d observed requests are still blocked with the exclusion (other rules match)",
				m.Cluster.After, m.Cluster.Total))
		}
		if m.Regressions > 0 && m.Attack != nil {
			m.FPRisk = fmt.Sprintf("security: %d of %d corpus attacks blocked today would no longer be blocked at %s under %s",
				m.Regressions, m.Attack.Before, c.Target, c.Evidence.PathTemplate)
		} else {
			m.FPRisk = "no corpus attack stops being blocked at this target"
		}
	} else {
		if m.Cluster.Total == 0 || float64(m.Cluster.After) < 0.8*float64(m.Cluster.Total) {
			reasons = append(reasons, fmt.Sprintf("matches only %d of %d observed attacks", m.Cluster.After, m.Cluster.Total))
		}
		if m.Legit.After > 0 {
			reasons = append(reasons, fmt.Sprintf("matches %d of %d legitimate corpus requests", m.Legit.After, m.Legit.Total))
		}
		m.FPRisk = fmt.Sprintf("%d of %d legitimate corpus requests matched", m.Legit.After, m.Legit.Total)
	}
	m.GatePassed, m.GateReasons = len(reasons) == 0, reasons
}
