package replay

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
	"github.com/davielsant/waf_teledata/learning/analyze"
	"github.com/davielsant/waf_teledata/learning/corpus"
)

// A two-rule stand-in for CRS: "select" in any argument scores 5 and the anomaly rule blocks at 5.
// The real CRS is exercised by the lab run (docs/evidence/phase-6).
const fakeCRS = `SecRule ARGS "@rx select" "id:942100,phase:2,pass,log,t:none,t:lowercase,msg:'fake sqli',tag:'attack-sqli',setvar:'tx.score=+5'"
SecRule TX:SCORE "@ge 5" "id:949110,phase:2,deny,status:403,log,msg:'Inbound anomaly score exceeded'"
`

func testEnv(t *testing.T) Env {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "crs", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "crs", "crs-setup.conf.example"), []byte("# setup\n"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "crs", "rules", "REQUEST-942-FAKE.conf"), []byte(fakeCRS), 0o644))
	rec, err := filepath.Abs("../../dataplane/caddy/coraza.conf-recommended")
	must(err)
	return Env{CRSDir: filepath.Join(dir, "crs"), CRSVersion: "fake", Recommended: rec, WorkDir: dir}
}

var site = sitecfg.Site{Name: "blog", Hosts: []string{"blog.example.com"}, Mode: sitecfg.ModeBlock, ParanoiaLevel: 1,
	MaxBodyBytes: 1 << 20, MaxArgs: 1000}

func corpora(t *testing.T) (corpus.Corpus, corpus.Corpus) {
	l, err := corpus.Legit()
	if err != nil {
		t.Fatal(err)
	}
	a, err := corpus.Attacks()
	if err != nil {
		t.Fatal(err)
	}
	return l, a
}

func exclusion() analyze.Candidate {
	return analyze.Candidate{Kind: analyze.KindExclusion, Site: "blog", Scope: "/blog/post", Exact: true, RuleID: 942100, Target: "ARGS:comment",
		Samples: []analyze.Sample{{EventID: "e1", Method: "GET", URI: "/blog/post?comment=please+select+size"},
			{EventID: "e2", Method: "POST", URI: "/blog/post", Body: "comment=select+a+plan"}},
		Evidence: analyze.Evidence{SampleEventIDs: []string{"e1", "e2"}, Location: "query", SamplePath: "/blog/post", PathTemplate: "/blog/post"}}
}

func TestExclusionReplay(t *testing.T) {
	env := testEnv(t)
	legit, attacks := corpora(t)
	c := exclusion()
	in := Input{Site: site, Candidate: c, ID: 1100001, SecLang: c.SecLang(1100001), Legit: legit, Attacks: attacks}
	m, tests, err := Run(env, in)
	if err != nil {
		t.Fatal(err)
	}
	if !m.GatePassed || m.Cluster.Before != 2 || m.Cluster.After != 0 || m.Cluster.Passed != 2 {
		t.Fatalf("cluster metrics = %+v, gate %v %v", m.Cluster, m.GatePassed, m.GateReasons)
	}
	// "Please select your size" is blocked by the stand-in rule today and allowed with the exclusion.
	if m.Legit.Before == 0 || m.Legit.After != 0 {
		t.Fatalf("legit metrics = %+v", m.Legit)
	}
	// With only one detection rule, every corpus attack it blocked is a regression: shown, not hidden.
	if m.Attack == nil || m.Regressions == 0 || m.Regressions != m.Attack.Before || !strings.HasPrefix(m.FPRisk, "security:") {
		t.Fatalf("attack metrics = %+v regressions %d risk %q", m.Attack, m.Regressions, m.FPRisk)
	}
	if len(tests) != 2+len(legit.Values)+len(attacks.Values) {
		t.Fatalf("tests = %d", len(tests))
	}
	// Reproducible: the same inputs give the same digest and the same counts.
	m2, tests2, err := Run(env, in)
	if err != nil {
		t.Fatal(err)
	}
	m.CostMeasured, m2.CostMeasured = nil, nil
	if !reflect.DeepEqual(m, m2) || !reflect.DeepEqual(tests, tests2) || m.InputsSHA256 == "" {
		t.Fatalf("replay not reproducible:\n%+v\n%+v", m, m2)
	}
	// Any change to the inputs changes the digest.
	in.SecLang += "\n# changed"
	m3, _, err := Run(env, in)
	if err != nil {
		t.Fatal(err)
	}
	if m3.InputsSHA256 == m.InputsSHA256 {
		t.Fatal("digest ignores the rule text")
	}
}

func TestExclusionThatDoesNotHelpFails(t *testing.T) {
	env := testEnv(t)
	legit, attacks := corpora(t)
	c := exclusion()
	c.Target = "ARGS:other" // excludes the wrong argument: the observed requests stay blocked
	m, _, err := Run(env, Input{Site: site, Candidate: c, ID: 1100001, SecLang: c.SecLang(1100001), Legit: legit, Attacks: attacks})
	if err != nil {
		t.Fatal(err)
	}
	if m.GatePassed || len(m.GateReasons) == 0 {
		t.Fatalf("gate passed for a useless exclusion: %+v", m)
	}
}

func patch(words ...string) analyze.Candidate {
	return analyze.Candidate{Kind: analyze.KindVirtualPatch, Site: "blog", Scope: "/search", Exact: true, Target: "ARGS:q", Category: "sqli", Words: words,
		Samples: []analyze.Sample{{EventID: "p1", Method: "GET", URI: "/search?q=1%20union%20select%201,2"},
			{EventID: "p2", Method: "GET", URI: "/search?q=2%20UNION/**/SELECT%20x"}},
		Evidence: analyze.Evidence{SampleEventIDs: []string{"p1", "p2"}, Location: "query", SamplePath: "/search", PathTemplate: "/search"}}
}

func TestVirtualPatchReplay(t *testing.T) {
	env := testEnv(t)
	legit, attacks := corpora(t)
	c := patch("union", "select")
	m, _, err := Run(env, Input{Site: site, Candidate: c, ID: 1100002, SecLang: c.SecLang(1100002), Legit: legit, Attacks: attacks})
	if err != nil {
		t.Fatal(err)
	}
	if !m.GatePassed || m.Cluster.After != 2 || m.Legit.After != 0 || m.Attack != nil {
		t.Fatalf("metrics = %+v gate %v", m, m.GateReasons)
	}
	// A pattern that also matches ordinary input fails the false-positive gate.
	c = patch("select", "your")
	c.Samples = []analyze.Sample{{EventID: "p3", Method: "GET", URI: "/search?q=select%20your%20x"}}
	m, _, err = Run(env, Input{Site: site, Candidate: c, ID: 1100003, SecLang: c.SecLang(1100003), Legit: legit, Attacks: attacks})
	if err != nil {
		t.Fatal(err)
	}
	if m.GatePassed || m.Legit.After == 0 {
		t.Fatalf("false-positive pattern passed: %+v", m)
	}
}

func TestRuleCorazaRefusesFailsGate(t *testing.T) {
	env := testEnv(t)
	legit, attacks := corpora(t)
	c := patch("union", "select")
	m, _, err := Run(env, Input{Site: site, Candidate: c, ID: 1100004, SecLang: `SecRule ARGS "@rx (" "id:1100004,phase:2,deny"`, Legit: legit, Attacks: attacks})
	if err != nil {
		t.Fatal(err)
	}
	if m.GatePassed || len(m.GateReasons) == 0 || !strings.Contains(m.GateReasons[0], "Coraza refused") {
		t.Fatalf("metrics = %+v", m)
	}
}
