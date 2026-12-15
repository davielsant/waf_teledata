package publish

import (
	"strings"
	"testing"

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
	before, after := string(files["rules/sites/blog/before-crs.conf"]), string(files["rules/sites/blog/after-crs.conf"])
	if !strings.Contains(before, "# rule 1100001 version 1") || strings.Contains(before, "1100002") {
		t.Fatalf("before-crs:\n%s", before)
	}
	if !strings.Contains(after, "# rule 1100002 version 3") || strings.Contains(after, "1100001") {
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
