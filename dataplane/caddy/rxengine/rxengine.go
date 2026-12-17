// Package rxengine holds the project's Coraza operator plugins: the regular-expression engine behind
// @rx, selected when the process starts, and @crossFieldInjection (crossfield.go). It is compiled into Caddy with xcaddy (--with). Phase 0 PoC, not product code.
//
// WAF_RX_ENGINE:
//
//	go  (default) Go's regexp, as shipped by Coraza
//	re2           RE2 through github.com/wasilibs/go-re2 (native libre2 with -tags re2_cgo;
//	              WebAssembly without it)
//
// WAF_RX_PREFILTER (re2 only):
//
//	on  (default) literal prefilter before RE2 (prefilter.go)
//	off           RE2 on every evaluation (A/B measurement)
//
// An unknown value stops the process at start-up: a typo must never fall back to another engine silently.
package rxengine

import (
	"fmt"
	"os"
)

func init() {
	registerCrossField() // @crossFieldInjection, whatever the regex engine (crossfield.go)
	switch e := os.Getenv("WAF_RX_ENGINE"); e {
	case "", "go":
	case "re2":
		switch p := os.Getenv("WAF_RX_PREFILTER"); p {
		case "", "on":
			usePrefilter = true
		case "off":
		default:
			panic(fmt.Sprintf("WAF_RX_PREFILTER=%q: want on or off", p))
		}
		registerRE2()
	default:
		panic(fmt.Sprintf("WAF_RX_ENGINE=%q: want go or re2", e))
	}
}
