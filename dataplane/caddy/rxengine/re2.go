// RE2-backed @rx operator. Ported from github.com/corazawaf/coraza-wasilibs v0.3.0 rx.go
// (Apache-2.0, Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors), without the
// experimental regex prefilter, so only github.com/wasilibs/go-re2 is linked: with -tags re2_cgo that
// is the system libre2 through cgo, with no WebAssembly runtime in the binary.
// Semantics follow Coraza's own rx operator: (?sm) prefix, Latin-1 matching for patterns that match
// arbitrary bytes, and up to 10 capture groups when the rule captures.
package rxengine

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	re2 "github.com/wasilibs/go-re2"
	"github.com/wasilibs/go-re2/experimental"
)

func registerRE2() { plugins.RegisterOperator("rx", newRE2RX) }

// usePrefilter is set from WAF_RX_PREFILTER when the engine is registered.
var usePrefilter bool

// prefilterFor returns the pattern's prefilter, memoized like the compiled regexp: every site's WAF
// loads the same CRS patterns, and a prefilter per rule and per site was the largest share of the
// live heap (Phase 10 soak).
func prefilterFor(m plugintypes.Memoizer, pattern string) *prefilter {
	if !usePrefilter {
		return nil
	}
	pf, _ := compile(m, "prefilter:"+pattern, func() (any, error) { return newPrefilter(pattern), nil })
	return pf.(*prefilter)
}

type re2rx struct {
	re *re2.Regexp
	pf *prefilter // nil: always run RE2
}

func compile(m plugintypes.Memoizer, key string, fn func() (any, error)) (any, error) {
	if m != nil {
		return m.Do(key, fn)
	}
	return fn()
}

func newRE2RX(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := fmt.Sprintf("(?sm)%s", options.Arguments)
	if matchesArbitraryBytes(data) {
		re, err := compile(options.Memoizer, "re2-latin1:"+options.Arguments, func() (any, error) {
			return experimental.CompileLatin1(options.Arguments)
		})
		if err != nil {
			return nil, fmt.Errorf("rx (re2, latin1) %q: %w", options.Arguments, err)
		}
		return &re2rx{re: re.(*re2.Regexp), pf: prefilterFor(options.Memoizer, options.Arguments)}, nil
	}
	re, err := compile(options.Memoizer, "re2:"+data, func() (any, error) { return re2.Compile(data) })
	if err != nil {
		return nil, fmt.Errorf("rx (re2) %q: %w", options.Arguments, err)
	}
	return &re2rx{re: re.(*re2.Regexp), pf: prefilterFor(options.Memoizer, options.Arguments)}, nil
}

func (o *re2rx) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if !o.pf.mayMatch(value) { // no required literal: RE2 cannot match (prefilter.go)
		return false
	}
	if !tx.Capturing() {
		return o.re.MatchString(value)
	}
	match := o.re.FindStringSubmatchIndex(value)
	if match == nil {
		return false
	}
	for i := 0; i < len(match)/2; i++ {
		if i == 9 {
			return true
		}
		if match[2*i] >= 0 {
			tx.CaptureField(i, value[match[2*i]:match[2*i+1]])
		} else {
			tx.CaptureField(i, "")
		}
	}
	return true
}

// matchesArbitraryBytes reports whether the expression contains \x escapes that decode to invalid UTF-8,
// in which case it must be matched byte-wise (Latin-1), as Coraza does with binaryregexp.
func matchesArbitraryBytes(expr string) bool {
	decoded := make([]byte, 0, len(expr))
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c != '\\' {
			decoded = append(decoded, c)
			continue
		}
		if i+3 >= len(expr) {
			decoded = append(decoded, expr[i:]...)
			break
		}
		if expr[i+1] != 'x' {
			decoded = append(decoded, expr[i])
			continue
		}
		sub := expr[i:]
		advance := 3
		if len(sub) >= 6 && sub[2] == '{' {
			if end := strings.IndexByte(sub, '}'); end != -1 {
				sub = `\x` + sub[3:end]
				advance = end
			}
		}
		v, mb, _, err := strconv.UnquoteChar(sub, 0)
		if err != nil || mb {
			decoded = append(decoded, expr[i])
			continue
		}
		decoded = append(decoded, byte(v))
		i += advance
	}
	return !utf8.Valid(decoded)
}
