package publish

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/rulelint"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

const (
	exclusion = `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`
	patch     = "SecRule REQUEST_FILENAME \"@streq /s\" \"id:1100002,phase:2,deny,status:403,log,t:none,msg:'Generated virtual patch: sqli at ARGS:q',chain\"" +
		"\n    SecRule ARGS:q \"@rx union[^a-z0-9]{1,10}select\" \"t:none,t:urlDecodeUni,t:lowercase\""
)

func TestSiteRuleFiles(t *testing.T) {
	cfg := &sitecfg.Config{Sites: []sitecfg.Site{{Name: "blog", Mode: sitecfg.ModeBlock}, {Name: "old", Mode: sitecfg.ModeMaintenance}}}
	files, err := SiteRuleFiles(cfg, []GeneratedRule{
		{Site: "blog", ID: 1100002, Kind: rulelint.KindVirtualPatch, Version: 3, SecLang: patch},
		{Site: "blog", ID: 1100001, Kind: rulelint.KindExclusion, Version: 1, SecLang: exclusion},
		{Site: "gone", ID: 1100003, Kind: rulelint.KindExclusion, Version: 1, SecLang: strings.Replace(exclusion, "1100001", "1100003", 1)}, // a deleted site: not shipped
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("files = %v", files)
	}
	// Both kinds go before CRS (ADR-0019): the exclusion at phase 1, the patch first in phase 2.
	before, after := string(files["rules/sites/blog/before-crs.conf"]), string(files["rules/sites/blog/after-crs.conf"])
	if !strings.Contains(before, "# rule 1100001 version 1 (enforce)") || !strings.Contains(before, "# rule 1100002 version 3 (enforce)") ||
		strings.Index(before, "1100001") > strings.Index(before, "1100002") {
		t.Fatalf("before-crs:\n%s", before)
	}
	if strings.Contains(after, "1100001") || strings.Contains(after, "1100002") {
		t.Fatalf("after-crs:\n%s", after)
	}
	if _, err := SiteRuleFiles(cfg, []GeneratedRule{{Site: "blog", ID: 942100, Kind: rulelint.KindExclusion, SecLang: exclusion}}); err == nil {
		t.Fatal("rule outside the generated range accepted")
	}
	// A rule that fails the policy is refused at bundle build, whatever wrote it to the database.
	evil := `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"`
	if _, err := SiteRuleFiles(cfg, []GeneratedRule{{Site: "blog", ID: 1100001, Kind: rulelint.KindExclusion, SecLang: evil}}); err == nil {
		t.Fatal("rule disabling the engine accepted")
	}
}

// In shadow (ADR-0019) a virtual patch is loaded log-only and an exclusion is not loaded at all.
func TestShadowRules(t *testing.T) {
	cfg := &sitecfg.Config{Sites: []sitecfg.Site{{Name: "blog", Mode: sitecfg.ModeBlock}}}
	files, err := SiteRuleFiles(cfg, []GeneratedRule{
		{Site: "blog", ID: 1100002, Kind: rulelint.KindVirtualPatch, Version: 1, SecLang: patch, Mode: ModeShadow},
		{Site: "blog", ID: 1100001, Kind: rulelint.KindExclusion, Version: 1, SecLang: exclusion, Mode: ModeShadow},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := string(files["rules/sites/blog/before-crs.conf"])
	if strings.Contains(before, "ruleRemoveTargetById") || !strings.Contains(before, "exclusion 1100001 is not loaded") {
		t.Fatalf("shadow exclusion loaded:\n%s", before)
	}
	if strings.Contains(before, "deny") || !strings.Contains(before, "id:1100002,phase:2,pass,log") ||
		!strings.Contains(before, "ctl:auditEngine=On") || !strings.Contains(before, "(shadow)") {
		t.Fatalf("shadow patch:\n%s", before)
	}
	if _, err := SiteRuleFiles(cfg, []GeneratedRule{{Site: "blog", ID: 1100001, Kind: rulelint.KindExclusion, SecLang: exclusion, Mode: "audit"}}); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

// A node pool without organizations (ADR-0021) gets a signed bundle without sites: its nodes serve the
// health endpoint and refuse every host. Without AllowEmpty, an empty configuration is still refused.
func TestEmptyPoolBundle(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalConfig(sitecfg.ACME{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	in := Input{SitesJSON: raw, Key: priv, OutDir: out, ReleasesDir: "/bundles/releases", Now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	if _, err := Build(in); err == nil {
		t.Fatal("empty configuration accepted without AllowEmpty")
	}
	in.AllowEmpty = true
	v, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bundle.Verify(filepath.Join(out, v), priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	caddyfile, err := os.ReadFile(filepath.Join(out, v, m.Entry))
	if err != nil {
		t.Fatal(err)
	}
	c := string(caddyfile)
	if len(m.Probes) != 0 || !strings.Contains(c, "bundle-version:"+v) || !strings.Contains(c, `respond "unknown host" 421`) ||
		regexp.MustCompile(`(?m)^\s*reverse_proxy\s`).MatchString(c) || strings.Contains(c, "# site ") {
		t.Fatalf("empty pool bundle:\n%s", c)
	}
}
