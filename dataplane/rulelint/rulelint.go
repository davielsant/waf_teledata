// Package rulelint is the policy every learning-generated rule must satisfy (ADR-0013 §6). The
// learning engine applies it before replay, the API before approval and the bundle builder before
// signing, so a non-conforming rule cannot reach the data plane even if it was written to the
// database by other means.
package rulelint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Rule ID ranges (rules/README.md) and the CRS detection rules an exclusion may touch.
const (
	GeneratedMinID = 1100000
	GeneratedMaxID = 1199999
	DetectionMin   = 911000
	DetectionMax   = 944999
)

// Kinds of generated rules. KindShadowPatch is not stored: it is the log-only form of an approved
// virtual patch in its shadow stage (Shadow, ADR-0019), checked by Lint before it is bundled.
const (
	KindExclusion    = "exclusion"
	KindVirtualPatch = "virtual-patch"
	KindShadowPatch  = "virtual-patch-shadow"
)

// MaxExclusionRules is how many CRS rules one generated exclusion may remove from its target
// (ADR-0019: multi-rule false positives).
const MaxExclusionRules = 3

// auditOn is the only other ctl a generated rule may carry: the chained rule of a shadow patch,
// so a match that lets the request pass still reaches the event spool.
const auditOn = "auditEngine=On"

var (
	secRuleRE  = regexp.MustCompile(`^SecRule ([A-Za-z_]+(?::[A-Za-z0-9_.-]{1,64})?) "([^"]*)" "([^"]*)"$`)
	operatorRE = regexp.MustCompile(`^@(streq|beginsWith|rx) (.+)$`)
	ctlRE      = regexp.MustCompile(`^ruleRemoveTargetById=([0-9]{6});(ARGS|ARGS_NAMES):[A-Za-z0-9_.-]{1,64}$`)
	scopeRE    = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	quotedRE   = regexp.MustCompile(`^'[A-Za-z0-9 :._/-]{1,120}'$`)
	// Everything a generated rule may say. exec, setvar, ctl:ruleEngine, ruleRemoveById, file
	// operators and every other directive are refused by omission.
	allowedActions = map[string]bool{"id": true, "phase": true, "pass": true, "deny": true, "status": true, "log": true,
		"nolog": true, "t": true, "msg": true, "tag": true, "severity": true, "chain": true, "ctl": true}
	allowedTransforms = map[string]bool{"none": true, "urlDecodeUni": true, "lowercase": true}
)

type parsedRule struct {
	variable, operator, argument string
	actions                      map[string][]string
}

// splitActions splits on commas outside single quotes.
func splitActions(s string) []string {
	var out []string
	var b strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '\'':
			quoted = !quoted
			b.WriteRune(r)
		case r == ',' && !quoted:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	return append(out, b.String())
}

// parse splits generated SecLang into its rules; it reports lines outside the allowed syntax.
func parse(seclang string) ([]parsedRule, []string) {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	var rules []parsedRule
	for n, line := range strings.Split(seclang, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			bad("line %d: continuation lines are not allowed", n+1)
			continue
		}
		m := secRuleRE.FindStringSubmatch(line)
		if m == nil {
			bad("line %d: only single-line SecRule directives are allowed", n+1)
			continue
		}
		pr := parsedRule{variable: m[1], actions: map[string][]string{}}
		om := operatorRE.FindStringSubmatch(m[2])
		if om == nil {
			bad("line %d: operator must be @streq, @beginsWith or @rx", n+1)
			continue
		}
		pr.operator, pr.argument = om[1], om[2]
		for _, a := range splitActions(m[3]) {
			name, val, _ := strings.Cut(strings.TrimSpace(a), ":")
			if !allowedActions[name] {
				bad("line %d: action %q is not allowed", n+1, name)
				continue
			}
			pr.actions[name] = append(pr.actions[name], val)
		}
		rules = append(rules, pr)
	}
	return rules, errs
}

// Lint checks generated SecLang against the policy of ADR-0013 §6 and ADR-0019. It returns every
// problem found; an empty result means the text may go to replay (where Coraza must also accept it).
func Lint(kind, seclang string, id int) []string {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if id < GeneratedMinID || id > GeneratedMaxID {
		bad("rule id %d outside the generated range %d-%d", id, GeneratedMinID, GeneratedMaxID)
	}
	if len(seclang) > 4000 {
		bad("rule text longer than 4000 characters")
	}
	rules, perrs := parse(seclang)
	errs = append(errs, perrs...)
	if len(errs) > 0 {
		return errs
	}
	has := func(r parsedRule, a string) bool { _, ok := r.actions[a]; return ok }
	one := func(r parsedRule, a string) string {
		if v := r.actions[a]; len(v) == 1 {
			return v[0]
		}
		return ""
	}
	for i, r := range rules {
		for _, t := range r.actions["t"] {
			if !allowedTransforms[t] {
				bad("rule %d: transformation %q is not allowed", i+1, t)
			}
		}
		for _, v := range append(append([]string{}, r.actions["msg"]...), r.actions["tag"]...) {
			if !quotedRE.MatchString(v) {
				bad("rule %d: message or tag %q has characters outside the allowed set", i+1, v)
			}
		}
		for _, v := range r.actions["ctl"] {
			if v == auditOn && kind == KindShadowPatch && i == 1 {
				continue // checked with the shadow form below
			}
			cm := ctlRE.FindStringSubmatch(v)
			if cm == nil {
				bad("rule %d: ctl %q is not allowed (only ruleRemoveTargetById of a CRS detection rule on ARGS)", i+1, v)
				continue
			}
			if rid, _ := strconv.Atoi(cm[1]); rid < DetectionMin || rid > DetectionMax {
				bad("rule %d: ctl may only remove targets of CRS detection rules %d-%d", i+1, DetectionMin, DetectionMax)
			}
		}
		if r.operator == "rx" {
			if _, err := regexp.Compile(r.argument); err != nil {
				bad("rule %d: invalid regular expression: %v", i+1, err)
			}
		} else if !scopeRE.MatchString(r.argument) || r.variable != "REQUEST_FILENAME" {
			bad("rule %d: @%s is only allowed on REQUEST_FILENAME with a plain path", i+1, r.operator)
		}
		if i == 0 {
			if got := one(r, "id"); got != strconv.Itoa(id) {
				bad("rule 1: id %q, want %d", got, id)
			}
			if r.variable != "REQUEST_FILENAME" {
				bad("rule 1: must be scoped by REQUEST_FILENAME")
			}
		} else if has(r, "id") || has(r, "phase") || has(r, "deny") || has(r, "pass") || has(r, "msg") ||
			(has(r, "ctl") && (kind != KindShadowPatch || one(r, "ctl") != auditOn)) {
			bad("rule %d: a chained rule may not carry id, phase, disruptive actions, ctl or msg", i+1)
		}
	}
	if len(errs) > 0 {
		return errs
	}
	switch kind {
	case KindExclusion:
		r := rules[0]
		if n := len(r.actions["ctl"]); len(rules) != 1 || one(r, "phase") != "1" || !has(r, "pass") || !has(r, "nolog") ||
			n < 1 || n > MaxExclusionRules || has(r, "deny") || has(r, "chain") {
			bad("exclusion: must be one phase-1 rule with pass, nolog and 1-%d ctl", MaxExclusionRules)
		} else {
			targets, ids := map[string]bool{}, map[string]bool{}
			for _, v := range r.actions["ctl"] {
				if cm := ctlRE.FindStringSubmatch(v); cm != nil {
					ids[cm[1]] = true
					targets[strings.SplitN(v, ";", 2)[1]] = true
				}
			}
			if len(targets) != 1 || len(ids) != len(r.actions["ctl"]) {
				bad("exclusion: every ctl must remove a different rule from the same target")
			}
		}
	case KindVirtualPatch:
		r := rules[0]
		if len(rules) != 2 || one(r, "phase") != "2" || !has(r, "deny") || !has(r, "log") || !has(r, "msg") || !has(r, "chain") ||
			has(r, "pass") || has(r, "ctl") || one(r, "status") != "403" {
			bad("virtual patch: must be a phase-2 deny (403) with log, msg and one chained rule")
		} else if c := rules[1]; c.operator != "rx" || !strings.HasPrefix(c.variable, "ARGS:") {
			bad("virtual patch: the chained rule must be @rx on one ARGS target")
		}
	case KindShadowPatch:
		r := rules[0]
		if len(rules) != 2 || one(r, "phase") != "2" || !has(r, "pass") || !has(r, "log") || !has(r, "msg") || !has(r, "chain") ||
			has(r, "deny") || has(r, "status") || has(r, "ctl") {
			bad("shadow virtual patch: must be a phase-2 pass with log, msg and one chained rule")
		} else if c := rules[1]; c.operator != "rx" || !strings.HasPrefix(c.variable, "ARGS:") || one(c, "ctl") != auditOn {
			bad("shadow virtual patch: the chained rule must be @rx on one ARGS target with ctl:%s", auditOn)
		}
	default:
		bad("unknown candidate kind %q", kind)
	}
	return errs
}

// Shadow returns the log-only form of an approved virtual patch (ADR-0019): the request passes, the
// match is logged and audited. The result satisfies Lint(KindShadowPatch, ...).
func Shadow(seclang string, id int) (string, error) {
	if errs := Lint(KindVirtualPatch, seclang, id); len(errs) > 0 {
		return "", fmt.Errorf("not a valid virtual patch: %s", strings.Join(errs, "; "))
	}
	var out []string
	for _, line := range strings.Split(seclang, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		m := secRuleRE.FindStringSubmatch(t)
		first := len(out) == 0
		var acts []string
		for _, a := range splitActions(m[3]) {
			a = strings.TrimSpace(a)
			name, val, _ := strings.Cut(a, ":")
			switch {
			case first && (name == "deny" || name == "status"):
				continue
			case first && name == "log":
				acts = append(acts, "pass", "log")
				continue
			case name == "msg":
				a = "msg:'Shadow " + strings.TrimPrefix(strings.Trim(val, "'"), "Generated ") + "'"
			case name == "severity":
				a = "severity:'NOTICE'"
			}
			acts = append(acts, a)
		}
		indent := "    "
		if first {
			acts = append(acts[:len(acts)-1], "tag:'teledata/shadow'", acts[len(acts)-1]) // chain stays last
			indent = ""
		} else {
			acts = append(acts, "ctl:"+auditOn)
		}
		out = append(out, fmt.Sprintf(`%sSecRule %s "%s" "%s"`, indent, m[1], m[2], strings.Join(acts, ",")))
	}
	text := "# Shadow stage (ADR-0019): logged, not enforced.\n" + strings.Join(out, "\n")
	if errs := Lint(KindShadowPatch, text, id); len(errs) > 0 {
		return "", fmt.Errorf("shadow form refused: %s", strings.Join(errs, "; "))
	}
	return text, nil
}

// Info describes what a valid generated rule applies to, for monitoring (ADR-0019).
type Info struct {
	Scope   string // path or path prefix (REQUEST_FILENAME)
	Exact   bool   // Scope is a whole path
	Target  string // ARGS:name or ARGS_NAMES:name
	Removes []int  // exclusion: the CRS rules removed from Target
}

// Inspect returns the scope and target of a generated rule that satisfies Lint.
func Inspect(kind, seclang string, id int) (Info, error) {
	if errs := Lint(kind, seclang, id); len(errs) > 0 {
		return Info{}, fmt.Errorf("rule %d: %s", id, strings.Join(errs, "; "))
	}
	rules, _ := parse(seclang)
	inf := Info{Scope: rules[0].argument, Exact: rules[0].operator == "streq"}
	if kind == KindExclusion {
		for _, v := range rules[0].actions["ctl"] {
			cm := ctlRE.FindStringSubmatch(v)
			rid, _ := strconv.Atoi(cm[1])
			inf.Removes = append(inf.Removes, rid)
			inf.Target = strings.SplitN(v, ";", 2)[1]
		}
	} else {
		inf.Target = rules[1].variable
	}
	return inf, nil
}

// InScope reports whether a request path is covered by the rule's scope.
func (i Info) InScope(path string) bool {
	if i.Exact {
		return path == i.Scope
	}
	return strings.HasPrefix(path, i.Scope)
}

// CRS log data of a detection rule: "Matched Data: <x> found within <collection>:<name>: <value>".
var matchDataRE = regexp.MustCompile(`(?s)^Matched Data: .*? found within (ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES):([A-Za-z0-9_.-]{1,64}): (.*)$`)

// MatchedData parses a rule's log data into the collection, argument name and matched value. The
// learning engine and the API's rule monitor read events through it, so both read them the same way.
func MatchedData(data string) (collection, name, value string, ok bool) {
	sm := matchDataRE.FindStringSubmatch(data)
	if sm == nil {
		return "", "", "", false
	}
	return sm[1], sm[2], sm[3], true
}

// MatchTarget is the generated-rule target (ARGS:name or ARGS_NAMES:name) of a parsed match.
func MatchTarget(collection, name string) string {
	if strings.HasSuffix(collection, "_NAMES") {
		return "ARGS_NAMES:" + name
	}
	return "ARGS:" + name
}
