package analyze

import (
	"fmt"
	"strings"

	"github.com/davielsant/waf_teledata/dataplane/rulelint"
)

// Generated rule IDs (rules/README.md).
const (
	GeneratedMinID = rulelint.GeneratedMinID
	GeneratedMaxID = rulelint.GeneratedMaxID
)

// Lint checks generated SecLang against the policy of ADR-0013 §6 (shared with the API and the
// bundle builder, which check it again).
func Lint(kind, seclang string, id int) []string { return rulelint.Lint(kind, seclang, id) }

// SecLang renders the candidate with rule ID id. Only these two fixed templates exist: the engine
// never writes free-form rules (ADR-0013).
func (c Candidate) SecLang(id int) string {
	op := "@beginsWith"
	if c.Exact {
		op = "@streq"
	}
	if c.Kind == KindExclusion {
		ctls := make([]string, 0, len(c.Removes()))
		for _, r := range c.Removes() {
			ctls = append(ctls, fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s", r, c.Target))
		}
		what := fmt.Sprintf("CRS rule %d does", c.RuleID)
		if len(c.RuleIDs) > 1 {
			what = "CRS rules " + ruleKey(0, c.RuleIDs) + " do"
		}
		return fmt.Sprintf("# Generated exclusion (ADR-0013): %s not inspect %s under %s.\n"+
			`SecRule REQUEST_FILENAME "%s %s" "id:%d,phase:1,pass,nolog,t:none,%s"`,
			what, c.Target, c.Scope, op, c.Scope, id, strings.Join(ctls, ","))
	}
	return fmt.Sprintf("# Generated virtual patch (ADR-0013): %s at %s under %s.\n"+
		`SecRule REQUEST_FILENAME "%s %s" "id:%d,phase:2,deny,status:403,log,t:none,msg:'Generated virtual patch: %s at %s',`+
		`tag:'attack-%s',tag:'teledata/generated',severity:'CRITICAL',chain"`+"\n"+
		`    SecRule %s "@rx %s" "t:none,t:urlDecodeUni,t:lowercase"`,
		c.Category, c.Target, c.Scope, op, c.Scope, id, c.Category, c.Target, c.Category, c.Target, c.Pattern())
}
