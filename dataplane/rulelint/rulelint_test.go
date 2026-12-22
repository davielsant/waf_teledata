package rulelint

import (
	"slices"
	"strings"
	"testing"
)

const (
	excl  = `SecRule REQUEST_FILENAME "@streq /a" "id:1100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:x"`
	patch = "SecRule REQUEST_FILENAME \"@beginsWith /s/\" \"id:1100002,phase:2,deny,status:403,log,t:none,msg:'Generated virtual patch: sqli at ARGS:q'," +
		"tag:'attack-sqli',tag:'teledata/generated',severity:'CRITICAL',chain\"" +
		"\n    SecRule ARGS:q \"@rx union[^a-z0-9]{1,10}select\" \"t:none,t:urlDecodeUni,t:lowercase\""
)

// Multi-rule exclusions (ADR-0019): up to three different rules, all on one target.
func TestExclusionWithSeveralRules(t *testing.T) {
	two := strings.Replace(excl, `ARGS:x"`, `ARGS:x,ctl:ruleRemoveTargetById=942190;ARGS:x"`, 1)
	if errs := Lint(KindExclusion, two, 1100001); len(errs) > 0 {
		t.Fatalf("two rules on one target refused: %v", errs)
	}
	for name, text := range map[string]string{
		"other target": strings.Replace(excl, `ARGS:x"`, `ARGS:x,ctl:ruleRemoveTargetById=942190;ARGS:y"`, 1),
		"same rule":    strings.Replace(excl, `ARGS:x"`, `ARGS:x,ctl:ruleRemoveTargetById=942100;ARGS:x"`, 1),
		"four rules": strings.Replace(excl, `ARGS:x"`, `ARGS:x,ctl:ruleRemoveTargetById=942190;ARGS:x,ctl:ruleRemoveTargetById=942200;ARGS:x,`+
			`ctl:ruleRemoveTargetById=942210;ARGS:x"`, 1),
		"audit ctl": strings.Replace(excl, `ARGS:x"`, `ARGS:x,ctl:auditEngine=On"`, 1),
	} {
		if errs := Lint(KindExclusion, text, 1100001); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	inf, err := Inspect(KindExclusion, two, 1100001)
	if err != nil || inf.Scope != "/a" || !inf.Exact || inf.Target != "ARGS:x" || !slices.Equal(inf.Removes, []int{942100, 942190}) {
		t.Fatalf("inspect = %+v, %v", inf, err)
	}
	if !inf.InScope("/a") || inf.InScope("/a/b") {
		t.Fatal("exact scope")
	}
}

func TestShadowPatch(t *testing.T) {
	text, err := Shadow(patch, 1100002)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"id:1100002,phase:2,pass,log,", "msg:'Shadow virtual patch: sqli at ARGS:q'", "tag:'teledata/shadow',chain\"",
		"severity:'NOTICE'", "t:lowercase,ctl:auditEngine=On\""} {
		if !strings.Contains(text, want) {
			t.Errorf("shadow form lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "deny") || strings.Contains(text, "status:") {
		t.Fatalf("shadow form still refuses:\n%s", text)
	}
	if errs := Lint(KindShadowPatch, text, 1100002); len(errs) > 0 {
		t.Fatalf("shadow form fails its own policy: %v", errs)
	}
	// The audit ctl is allowed only in the chained rule of the shadow form.
	if errs := Lint(KindVirtualPatch, text, 1100002); len(errs) == 0 {
		t.Fatal("shadow form accepted as an enforcing patch")
	}
	withAudit := strings.Replace(patch, `t:lowercase"`, `t:lowercase,ctl:auditEngine=On"`, 1)
	if errs := Lint(KindVirtualPatch, withAudit, 1100002); len(errs) == 0 {
		t.Fatal("audit ctl accepted in an enforcing patch")
	}
	if _, err := Shadow(excl, 1100001); err == nil {
		t.Fatal("an exclusion turned into a shadow patch")
	}
	inf, err := Inspect(KindVirtualPatch, patch, 1100002)
	if err != nil || inf.Scope != "/s/" || inf.Exact || inf.Target != "ARGS:q" || !inf.InScope("/s/x") {
		t.Fatalf("inspect = %+v, %v", inf, err)
	}
}

func TestMatchedData(t *testing.T) {
	coll, name, value, ok := MatchedData("Matched Data: union select found within ARGS_GET:q: 1 union select 2")
	if !ok || coll != "ARGS_GET" || name != "q" || value != "1 union select 2" || MatchTarget(coll, name) != "ARGS:q" {
		t.Fatalf("%q %q %q %v", coll, name, value, ok)
	}
	if MatchTarget("ARGS_NAMES", "q") != "ARGS_NAMES:q" {
		t.Fatal("names target")
	}
	if _, _, _, ok := MatchedData("Matched Data: x found within REQUEST_HEADERS:cookie: y"); ok {
		t.Fatal("header match parsed as an argument")
	}
}
