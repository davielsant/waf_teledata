// Package rxengine selects the regular-expression engine behind Coraza's @rx operator when the
// process starts. It is compiled into Caddy with xcaddy (--with). Phase 0 PoC, not product code.
//
// WAF_RX_ENGINE:
//
//	go  (default) Go's regexp, as shipped by Coraza
//	re2           RE2 through github.com/wasilibs/go-re2 (native libre2 with -tags re2_cgo;
//	              WebAssembly without it)
//
// An unknown value stops the process at start-up: a typo must never fall back to another engine silently.
package rxengine

import (
	"fmt"
	"os"
)

func init() {
	switch e := os.Getenv("WAF_RX_ENGINE"); e {
	case "", "go":
	case "re2":
		registerRE2()
	default:
		panic(fmt.Sprintf("WAF_RX_ENGINE=%q: want go or re2", e))
	}
}
