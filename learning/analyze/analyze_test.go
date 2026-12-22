package analyze

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func crs(id int, target, value string, tags ...string) Rule {
	return Rule{ID: id, Msg: fmt.Sprintf("rule %d", id), Data: "Matched Data: x found within " + target + ": " + value, Tags: tags}
}

func ev(id string, n int, ip, uri string, anomaly int, rules ...Rule) Event {
	return Event{ID: id, TS: t0.Add(time.Duration(n) * time.Minute), Site: "blog", Method: "GET", URI: uri, UserAgent: "Mozilla/5.0",
		SrcIP: ip, Engine: "On", Anomaly: anomaly, Rules: rules}
}

var sites = map[string]bool{"blog": true}

// Six sources leave a comment that only CRS 942100 dislikes: an exclusion candidate.
func benignEvents() []Event {
	var out []Event
	for i := 0; i < 6; i++ {
		v := fmt.Sprintf("please select size %d", i)
		out = append(out, ev(fmt.Sprintf("e%02d", i), i, fmt.Sprintf("198.51.100.%d", i+1),
			"/blog/post?comment="+strings.ReplaceAll(v, " ", "+"), 5, crs(942100, "ARGS:comment", v, "attack-sqli")))
	}
	return out
}

func TestExclusionCandidate(t *testing.T) {
	cs := Analyze(benignEvents(), nil, sites, Config{})
	if len(cs) != 1 {
		t.Fatalf("candidates = %d, want 1: %+v", len(cs), cs)
	}
	c := cs[0]
	if c.Kind != KindExclusion || c.RuleID != 942100 || c.Target != "ARGS:comment" || c.Scope != "/blog/post" || !c.Exact {
		t.Fatalf("candidate = %+v", c)
	}
	if c.Evidence.BenignSources != 6 || c.Evidence.DistinctValues != 6 || c.Evidence.Location != "query" || len(c.Samples) != 6 {
		t.Fatalf("evidence = %+v, samples %d", c.Evidence, len(c.Samples))
	}
	text := c.SecLang(1100007)
	want := `SecRule REQUEST_FILENAME "@streq /blog/post" "id:1100007,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:comment"`
	if !strings.Contains(text, want) {
		t.Fatalf("seclang:\n%s", text)
	}
	if errs := Lint(c.Kind, text, 1100007); len(errs) > 0 {
		t.Fatalf("lint: %v", errs)
	}
}

// The same events in any order give the same candidates (reproducibility starts here).
func TestAnalyzeIsDeterministic(t *testing.T) {
	evs := append(benignEvents(), patchEvents()...)
	want := Analyze(evs, nil, sites, Config{})
	for i := 0; i < 5; i++ {
		shuffled := append([]Event(nil), evs...)
		rand.New(rand.NewSource(int64(i))).Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		if got := Analyze(shuffled, nil, sites, Config{}); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d differs", i)
		}
	}
}

func TestFlaggedSourcesPreventExclusion(t *testing.T) {
	evs := benignEvents()
	// Two of the six sources were refused by reputation: the cluster no longer looks benign.
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		evs = append(evs, Event{ID: "intel-" + ip, TS: t0, Site: "blog", URI: "/", SrcIP: ip, Engine: "waf_intel"})
	}
	if cs := Analyze(evs, nil, sites, Config{}); len(cs) != 0 {
		t.Fatalf("candidates with flagged sources: %+v", cs)
	}
}

func TestReportLowersThreshold(t *testing.T) {
	evs := benignEvents()[:1]
	if cs := Analyze(evs, nil, sites, Config{}); len(cs) != 0 {
		t.Fatalf("one source without a report produced %d candidates", len(cs))
	}
	cs := Analyze(evs, map[string]bool{"e00": true}, sites, Config{})
	if len(cs) != 1 || cs[0].Evidence.Reports != 1 {
		t.Fatalf("reported event: %+v", cs)
	}
}

func TestUnknownOrMaintenanceSiteIgnored(t *testing.T) {
	if cs := Analyze(benignEvents(), nil, map[string]bool{"shop": true}, Config{}); len(cs) != 0 {
		t.Fatalf("site not inspecting traffic produced candidates")
	}
}

// Four sources send UNION-based injections that match two CRS rules: a virtual patch candidate.
func patchEvents() []Event {
	var out []Event
	for i := 0; i < 4; i++ {
		v := fmt.Sprintf("%d union select user,pass from users", i)
		out = append(out, ev(fmt.Sprintf("p%02d", i), 10+i, fmt.Sprintf("203.0.113.%d", i+1), "/search?q="+strings.ReplaceAll(v, " ", "%20"), 10,
			crs(942100, "ARGS:q", v, "attack-sqli"), crs(942190, "ARGS:q", v, "attack-sqli")))
	}
	return out
}

func TestVirtualPatchCandidate(t *testing.T) {
	cs := Analyze(patchEvents(), nil, sites, Config{})
	var c *Candidate
	for i := range cs {
		if cs[i].Kind == KindVirtualPatch {
			c = &cs[i]
		}
		if cs[i].Kind == KindExclusion {
			t.Fatalf("attack-like events must not produce exclusions: %+v", cs[i])
		}
	}
	if c == nil {
		t.Fatalf("no virtual patch: %+v", cs)
	}
	if c.Category != "sqli" || c.Target != "ARGS:q" || c.Evidence.Sources != 4 || c.Evidence.Coverage != 1 {
		t.Fatalf("candidate = %+v", c)
	}
	if got := strings.Join(c.Words, " "); got != "union select user pass" {
		t.Fatalf("words = %q", got)
	}
	text := c.SecLang(1100008)
	if !strings.Contains(text, `SecRule ARGS:q "@rx union[^a-z0-9]{1,10}select[^a-z0-9]{1,10}user[^a-z0-9]{1,10}pass" "t:none,t:urlDecodeUni,t:lowercase"`) ||
		!strings.Contains(text, "id:1100008,phase:2,deny,status:403,log") {
		t.Fatalf("seclang:\n%s", text)
	}
	if errs := Lint(c.Kind, text, 1100008); len(errs) > 0 {
		t.Fatalf("lint: %v", errs)
	}
}

func TestTemplateAndScope(t *testing.T) {
	for in, want := range map[string]string{
		"/api/items/123/reviews":                    "/api/items/*/reviews",
		"/u/4f9c1a2b3c4d5e6f":                       "/u/*",
		"/o/0b8f8e8a-1c2d-4e5f-8a9b-0c1d2e3f4a5b/x": "/o/*/x",
		"/blog/2026-12-15-post":                     "/blog/2026-12-15-post",
		"/a/b":                                      "/a/b",
	} {
		if got := Template(in); got != want {
			t.Errorf("Template(%q) = %q, want %q", in, got, want)
		}
	}
	if s, exact := scope("/api/items/*/reviews"); s != "/api/items/" || exact {
		t.Errorf("scope = %q %v", s, exact)
	}
}

func TestBodySamples(t *testing.T) {
	e := ev("b1", 0, "198.51.100.9", "/contact", 5, crs(942100, "ARGS_POST:message", "select a plan"))
	m, ok := parseMatch(e.Rules[0])
	if !ok {
		t.Fatal("no match")
	}
	s, loc, ok := buildSample(&e, m)
	if !ok || loc != "body" || s.Method != "POST" || s.Body != "message=select+a+plan" {
		t.Fatalf("sample = %+v %s", s, loc)
	}
	e.Rules[0] = crs(942100, "ARGS_POST:password", "[REDACTED]")
	m, _ = parseMatch(e.Rules[0])
	if _, _, ok := buildSample(&e, m); ok {
		t.Fatal("a redacted value must not be replayed")
	}
}

func TestRebuild(t *testing.T) {
	c := Analyze(benignEvents(), nil, sites, Config{})[0]
	stored := c
	stored.Samples = nil
	byID := map[string]Event{}
	for _, e := range benignEvents() {
		byID[e.ID] = e
	}
	Rebuild(&stored, byID)
	if !reflect.DeepEqual(stored.Samples, c.Samples) {
		t.Fatalf("rebuilt samples differ:\n%+v\n%+v", stored.Samples, c.Samples)
	}
}

func TestLintRefuses(t *testing.T) {
	ok := `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`
	if errs := Lint(KindExclusion, ok, 1100001); len(errs) > 0 {
		t.Fatalf("valid rule refused: %v", errs)
	}
	for name, text := range map[string]string{
		"engine off":        `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"`,
		"remove whole rule": `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"`,
		"anomaly rule":      `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=949110;ARGS:x"`,
		"other directive":   `SecRuleRemoveById 942100`,
		"include":           `Include /etc/passwd`,
		"exec":              `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,exec:/bin/sh"`,
		"setvar":            `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=1000"`,
		"id out of range":   strings.Replace(ok, "1100001", "942999", 1),
		"file operator":     `SecRule REQUEST_FILENAME "@inspectFile /x.sh" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`,
		"continuation":      `SecRule REQUEST_FILENAME "@streq /a" \`,
		"cookie target":     `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:s"`,
		"exclusion denies":  `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,deny,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`,
		"macro in message":  `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,msg:'x %{MATCHED_VAR}',t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`,
	} {
		id := 1100001
		if errs := Lint(KindExclusion, text, id); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	patch := "SecRule REQUEST_FILENAME \"@streq /s\" \"id:1100002,phase:2,pass,log,msg:'x',chain\"\n    SecRule ARGS:q \"@rx a\" \"t:none\""
	if errs := Lint(KindVirtualPatch, patch, 1100002); len(errs) == 0 {
		t.Error("a virtual patch that does not deny was accepted")
	}
}

// Thresholds are settings (ADR-0019): an organization or one site can ask for more sources.
func TestThresholdsPerSite(t *testing.T) {
	evs := benignEvents() // six sources
	if cs := Analyze(evs, nil, sites, Config{MinSources: 7}); len(cs) != 0 {
		t.Fatalf("organization threshold 7 ignored: %+v", cs)
	}
	if cs := Analyze(evs, nil, sites, Config{MinSources: 7, Sites: map[string]Thresholds{"blog": {MinSources: 6}}}); len(cs) != 1 {
		t.Fatalf("site override to 6 ignored: %d candidates", len(cs))
	}
	if cs := Analyze(evs, nil, sites, Config{Sites: map[string]Thresholds{"blog": {MinValues: 7}}}); len(cs) != 0 {
		t.Fatalf("site minimum of 7 values ignored: %+v", cs)
	}
	if cs := Analyze(evs, nil, sites, Config{Sites: map[string]Thresholds{"other": {MinSources: 50}}}); len(cs) != 1 {
		t.Fatalf("another site's override applied: %d candidates", len(cs))
	}
}

// A value that trips two CRS rules on one target: six sources, e.g. a product name with a quote.
func multiEvents() []Event {
	var out []Event
	for i := 0; i < 6; i++ {
		v := fmt.Sprintf("o'reilly select box %d", i)
		out = append(out, ev(fmt.Sprintf("m%02d", i), i, fmt.Sprintf("203.0.113.%d", i+1),
			"/shop/search?q="+strings.ReplaceAll(v, " ", "+"), 10,
			crs(942100, "ARGS:q", v, "attack-sqli"), crs(942190, "ARGS:q", v, "attack-sqli")))
	}
	return out
}

func TestMultiRuleFalsePositive(t *testing.T) {
	evs := multiEvents()
	// Without a human judgement two rules on one value look like an attack: no exclusion.
	for _, c := range Analyze(evs, nil, sites, Config{}) {
		if c.Kind == KindExclusion {
			t.Fatalf("exclusion without a report: %+v", c)
		}
	}
	// An operator reported one event: one exclusion removing both rules from that target only.
	cs := Analyze(evs, map[string]bool{"m03": true}, sites, Config{})
	var got []Candidate
	for _, c := range cs {
		if c.Kind == KindExclusion {
			got = append(got, c)
		} else {
			t.Errorf("a reported false positive fed a virtual patch: %+v", c.Title)
		}
	}
	if len(got) != 1 {
		t.Fatalf("exclusions = %d, want 1: %+v", len(got), got)
	}
	c := got[0]
	if c.RuleID != 942100 || fmt.Sprint(c.RuleIDs) != "[942100 942190]" || c.Target != "ARGS:q" || c.Evidence.BenignSources != 6 ||
		c.Evidence.FlaggedSources != 0 || c.Evidence.Reports != 1 {
		t.Fatalf("candidate = %+v / %+v", c, c.Evidence)
	}
	text := c.SecLang(1100009)
	if !strings.Contains(text, "ctl:ruleRemoveTargetById=942100;ARGS:q,ctl:ruleRemoveTargetById=942190;ARGS:q") {
		t.Fatalf("seclang:\n%s", text)
	}
	if errs := Lint(c.Kind, text, 1100009); len(errs) > 0 {
		t.Fatalf("lint: %v", errs)
	}
	single := Candidate{Kind: KindExclusion, Site: "blog", RuleID: 942100, Target: "ARGS:q", Evidence: c.Evidence}
	if c.Fingerprint() == single.Fingerprint() {
		t.Fatal("multi-rule and single-rule exclusions share a fingerprint")
	}
	// Rebuilt from stored events, the samples come back.
	byID := map[string]Event{}
	for _, e := range evs {
		byID[e.ID] = e
	}
	r := c
	Rebuild(&r, byID)
	if len(r.Samples) != len(c.Samples) {
		t.Fatalf("rebuilt %d samples, want %d", len(r.Samples), len(c.Samples))
	}
	// Rules on different targets are never merged into one exclusion.
	mixed := multiEvents()
	for i := range mixed {
		mixed[i].Rules[1] = crs(942190, "ARGS:other", "x", "attack-sqli")
	}
	for _, c := range Analyze(mixed, map[string]bool{"m03": true}, sites, Config{}) {
		if c.Kind == KindExclusion && len(c.RuleIDs) > 0 {
			t.Fatalf("multi-rule exclusion across targets: %+v", c)
		}
	}
}
