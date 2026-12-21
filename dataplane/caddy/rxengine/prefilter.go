package rxengine

import (
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"
)

// Literal prefilter for the @rx operator (L-006/L-015).
//
// Most (rule, argument) evaluations on benign traffic cannot match: a CRS pattern for SQL injection
// needs "select", "union", "sleep"... somewhere in the input, and a field holding "SKU-1042" contains
// none of them. Each such evaluation still costs a cgo call into RE2. The prefilter computes, once per
// pattern, a set of literals of which at least one must occur in every possible match (a necessary
// condition). When the input contains none of them the pattern cannot match, and RE2 is not called.
//
// Soundness rules (a wrong "cannot match" would be a missed attack):
//   - The analysis returns "no constraint" whenever it is unsure: a construct it does not model, a
//     pattern Go cannot parse, a literal outside ASCII, a set too large.
//   - Comparison is ASCII-case-insensitive on both sides, which can only weaken the condition.
//   - Inputs that are not pure ASCII go to RE2 unfiltered: Unicode case folding (k/K, s/ſ) and
//     Latin-1 byte matching are left entirely to RE2.
//   - Inputs longer than prefilterMaxInput go to RE2 unfiltered: RE2 is efficient on long inputs, and
//     the cost of the literal scan must stay bounded.
// TestPrefilterSoundness checks the analysis against RE2 on every CRS @rx pattern.

const (
	prefilterMaxInput = 512 // bytes: longer inputs are always matched by RE2
	maxSetSize        = 256 // literals per pattern; larger sets disable the prefilter
	maxExactSize      = 64  // strings kept while expanding a factored alternation
	maxLitLen         = 64
)

// prefilter is the compiled necessary condition of one pattern. A nil *prefilter means "no
// constraint" (always run RE2). It is immutable once built, so one value is shared by every rule and
// WAF instance with the same pattern (prefilterFor).
type prefilter struct {
	lits    []string       // lower-case ASCII; at least one occurs in every match
	byFirst *[256][]string // lits bucketed by first byte, built only for larger sets
	small   bool           // few literals: plain strings.Contains
}

// mayMatch reports whether the pattern can match value. false is only returned when no required
// literal occurs in value.
func (p *prefilter) mayMatch(value string) bool {
	if p == nil || len(value) > prefilterMaxInput {
		return true
	}
	lower, ok := asciiLower(value)
	if !ok {
		return true
	}
	if p.small {
		for _, l := range p.lits {
			if strings.Contains(lower, l) {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(lower); i++ {
		for _, l := range p.byFirst[lower[i]] {
			if strings.HasPrefix(lower[i:], l) {
				return true
			}
		}
	}
	return false
}

// asciiLower returns value in ASCII lower case, and false if value has a byte outside ASCII. It does
// not allocate when value has no upper-case letter.
func asciiLower(value string) (string, bool) {
	upper := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= utf8.RuneSelf {
			return "", false
		}
		if 'A' <= c && c <= 'Z' {
			upper = true
		}
	}
	if !upper {
		return value, true
	}
	b := []byte(value)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b), true
}

// newPrefilter analyses pattern (Coraza's argument, before the (?sm) prefix). It returns nil when no
// useful necessary condition is found.
func newPrefilter(pattern string) *prefilter {
	re, err := syntax.Parse("(?sm)"+pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	set := analyse(re).needOf()
	if set == nil || len(set) > maxSetSize {
		return nil
	}
	p := &prefilter{lits: set, small: len(set) <= 8}
	if !p.small {
		p.byFirst = new([256][]string)
		for _, l := range set {
			p.byFirst[l[0]] = append(p.byFirst[l[0]], l)
		}
	}
	return p
}

// node is the analysis of one sub-expression.
//   - exact: every string the sub-expression can match, if that set is small and finite (lower-case
//     ASCII; "" allowed); nil otherwise.
//   - need: a set of non-empty literals, one of which occurs in every match; nil means no constraint.
type node struct {
	exact []string
	need  []string
}

var unconstrained = node{}

func analyse(re *syntax.Regexp) node {
	switch re.Op {
	case syntax.OpLiteral:
		s, ok := asciiRunes(re.Rune)
		if !ok {
			return unconstrained
		}
		return exactNode([]string{s})
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return exactNode([]string{""})
	case syntax.OpCharClass:
		return charClass(re)
	case syntax.OpCapture:
		return analyse(re.Sub[0])
	case syntax.OpQuest:
		sub := analyse(re.Sub[0])
		if sub.exact != nil {
			return exactNode(union(sub.exact, []string{""}))
		}
		return unconstrained
	case syntax.OpStar:
		return unconstrained
	case syntax.OpPlus:
		return needNode(analyse(re.Sub[0]).needOf())
	case syntax.OpRepeat:
		if re.Min == 0 {
			return unconstrained
		}
		return needNode(analyse(re.Sub[0]).needOf())
	case syntax.OpConcat:
		return concat(re.Sub)
	case syntax.OpAlternate:
		subs := make([]node, len(re.Sub))
		allExact := true
		for i, s := range re.Sub {
			subs[i] = analyse(s)
			if subs[i].exact == nil {
				allExact = false
			}
		}
		if allExact {
			var all []string
			for _, s := range subs {
				all = union(all, s.exact)
			}
			if len(all) <= maxExactSize {
				return exactNode(all)
			}
		}
		var need []string
		for _, s := range subs {
			n := s.needOf()
			if n == nil {
				return unconstrained
			}
			need = union(need, n)
			if len(need) > maxSetSize {
				return unconstrained
			}
		}
		return needNode(need)
	default: // AnyChar, AnyCharNotNL, NoMatch and anything not modelled
		return unconstrained
	}
}

// concat expands runs of exact children (factored alternations such as s(?:elect|leep)) and keeps
// the strongest necessary set among the runs and the other children's needs.
func concat(subs []*syntax.Regexp) node {
	cur := []string{""}
	allExact := true
	var best []string
	consider := func(set []string) {
		if set == nil || hasEmpty(set) {
			return
		}
		if better(set, best) {
			best = set
		}
	}
	for _, s := range subs {
		n := analyse(s)
		if n.exact != nil {
			if prod, ok := product(cur, n.exact); ok {
				cur = prod
				continue
			}
		}
		allExact = false
		consider(cur)
		consider(n.needOf())
		cur = []string{""}
		if n.exact != nil { // too large to join: start a new run from it
			cur = n.exact
		}
	}
	if allExact {
		return exactNode(cur)
	}
	consider(cur)
	return needNode(best)
}

func (n node) needOf() []string {
	if n.exact != nil {
		if hasEmpty(n.exact) {
			return nil
		}
		return n.exact
	}
	return n.need
}

func exactNode(s []string) node { return node{exact: s, need: nil} }
func needNode(s []string) node  { return node{need: s} }

// better prefers the set whose shortest literal is longest, then the smaller set.
func better(a, b []string) bool {
	if b == nil {
		return true
	}
	ma, mb := minLen(a), minLen(b)
	if ma != mb {
		return ma > mb
	}
	return len(a) < len(b)
}

func minLen(s []string) int {
	m := -1
	for _, x := range s {
		if m < 0 || len(x) < m {
			m = len(x)
		}
	}
	return m
}

func hasEmpty(s []string) bool {
	for _, x := range s {
		if x == "" {
			return true
		}
	}
	return false
}

func product(a, b []string) ([]string, bool) {
	if len(a)*len(b) > maxExactSize {
		return nil, false
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			if len(x)+len(y) > maxLitLen {
				return nil, false
			}
			out = append(out, x+y)
		}
	}
	return dedupe(out), true
}

func union(a, b []string) []string { return dedupe(append(append([]string(nil), a...), b...)) }

func dedupe(s []string) []string {
	sort.Strings(s)
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// asciiRunes lower-cases a literal; false if it has a rune outside ASCII.
func asciiRunes(rs []rune) (string, bool) {
	b := make([]byte, len(rs))
	for i, r := range rs {
		if r >= utf8.RuneSelf {
			return "", false
		}
		c := byte(r)
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b), true
}

// charClass turns a small ASCII class ([sS], [0-3]) into its single-character strings.
func charClass(re *syntax.Regexp) node {
	var out []string
	for i := 0; i+1 < len(re.Rune); i += 2 {
		lo, hi := re.Rune[i], re.Rune[i+1]
		if hi >= utf8.RuneSelf || hi-lo > 8 {
			return unconstrained
		}
		for r := lo; r <= hi; r++ {
			c := byte(r)
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, string([]byte{c}))
		}
		if len(out) > 16 {
			return unconstrained
		}
	}
	if len(out) == 0 {
		return unconstrained
	}
	return exactNode(dedupe(out))
}
