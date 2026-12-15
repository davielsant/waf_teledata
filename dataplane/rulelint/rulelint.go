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

// Kinds of generated rules.
const (
	KindExclusion    = "exclusion"
	KindVirtualPatch = "virtual-patch"
)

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

// Lint checks generated SecLang against the policy of ADR-0013 §6. It returns every problem found;
// an empty result means the text may go to replay (where Coraza must also accept it).
func Lint(kind, seclang string, id int) []string {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if id < GeneratedMinID || id > GeneratedMaxID {
		bad("rule id %d outside the generated range %d-%d", id, GeneratedMinID, GeneratedMaxID)
	}
	if len(seclang) > 4000 {
		bad("rule text longer than 4000 characters")
	}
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
		} else if has(r, "id") || has(r, "phase") || has(r, "deny") || has(r, "pass") || has(r, "ctl") || has(r, "msg") {
			bad("rule %d: a chained rule may not carry id, phase, disruptive actions, ctl or msg", i+1)
		}
	}
	if len(errs) > 0 {
		return errs
	}
	switch kind {
	case KindExclusion:
		r := rules[0]
		if len(rules) != 1 || one(r, "phase") != "1" || !has(r, "pass") || !has(r, "nolog") || len(r.actions["ctl"]) != 1 ||
			has(r, "deny") || has(r, "chain") {
			bad("exclusion: must be one phase-1 rule with pass, nolog and exactly one ctl")
		}
	case KindVirtualPatch:
		r := rules[0]
		if len(rules) != 2 || one(r, "phase") != "2" || !has(r, "deny") || !has(r, "log") || !has(r, "msg") || !has(r, "chain") ||
			has(r, "pass") || has(r, "ctl") || one(r, "status") != "403" {
			bad("virtual patch: must be a phase-2 deny (403) with log, msg and one chained rule")
		} else if c := rules[1]; c.operator != "rx" || !strings.HasPrefix(c.variable, "ARGS:") {
			bad("virtual patch: the chained rule must be @rx on one ARGS target")
		}
	default:
		bad("unknown candidate kind %q", kind)
	}
	return errs
}
