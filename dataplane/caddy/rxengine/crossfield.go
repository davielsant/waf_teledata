package rxengine

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/libinjection-go"
)

// Cross-field injection detection (L-017).
//
// CRS evaluates every JSON field on its own, so an injection split across fields that the
// application later joins ("first" + "last", a query built from several parameters) passes. The
// @crossFieldInjection operator reads the raw JSON body (Coraza's JSON processor keeps it in
// TX:json_request_body) in document order and checks short windows of ADJACENT scalar values of the
// same object or array — 2 and 3 values, joined directly and with a space — with libinjection
// (SQLi, XSS; the library behind Coraza's @detectSQLi/@detectXSS). It is never a global
// concatenation of all fields.
//
// A window is reported only when the joined text is an injection and none of its parts is one on
// its own: single-field attacks are CRS's job, and this keeps the rule from duplicating CRS events.
//
// Bounds (an attacker cannot make the check expensive): nesting depth, value length, windows per
// body. Values longer than crossFieldMaxValue break a window (CRS inspects them whole). When the body
// holds more windows than crossFieldMaxWindows the operator reports it ("window limit"), so a crafted
// body cannot hide a split payload behind decoys: the site's rule then refuses or logs the request.
//
// The capture (TX.0) names the JSON paths and the kind, never the values (CLAUDE.md rule 10).

const (
	crossFieldMaxDepth   = 64 // = sitecfg.MaxJSONDepth: deeper bodies never reach this operator
	crossFieldMaxValue   = 512
	crossFieldMaxWindows = 4096
)

func registerCrossField() {
	plugins.RegisterOperator("crossFieldInjection", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return crossField{}, nil
	})
}

type crossField struct{}

type scalar struct {
	path, value string
}

// Evaluate reports a split injection in the raw JSON body value.
func (crossField) Evaluate(tx plugintypes.TransactionState, body string) bool {
	finding := crossFieldScan(body)
	if finding == "" {
		return false
	}
	if tx != nil && tx.Capturing() {
		tx.CaptureField(0, finding)
	}
	return true
}

// frame is one open JSON object or array.
type frame struct {
	path    string
	isArray bool
	index   int    // next element index (arrays)
	key     string // current member name (objects)
	haveKey bool
	run     []scalar // adjacent scalar values not yet checked
}

func (f *frame) childPath() string {
	if f.isArray {
		return f.path + "." + strconv.Itoa(f.index)
	}
	return f.path + "." + f.key
}

// advance moves past one member or element.
func (f *frame) advance() {
	if f.isArray {
		f.index++
	} else {
		f.haveKey = false
	}
}

type scanner struct {
	windows int
	finding string
}

// flush checks the windows of the frame's current run of adjacent values and starts a new run.
func (sc *scanner) flush(f *frame) {
	defer func() { f.run = f.run[:0] }()
	if sc.finding != "" || len(f.run) < 2 {
		return
	}
	for size := 2; size <= 3 && sc.finding == ""; size++ {
		for i := 0; i+size <= len(f.run) && sc.finding == ""; i++ {
			sc.windows++
			if sc.windows > crossFieldMaxWindows {
				sc.finding = "window limit: too many adjacent JSON values to check"
				return
			}
			sc.finding = checkWindow(f.run[i : i+size])
		}
	}
}

// crossFieldScan returns a description of the first split injection ("sqli: json.a + json.b"), the
// window-limit finding, or "" when there is none. Invalid JSON returns "": Coraza's own body
// processor has already flagged it (REQBODY_ERROR).
func crossFieldScan(body string) string {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var stack []*frame
	sc := &scanner{}
	for sc.finding == "" {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ""
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= crossFieldMaxDepth {
					return "" // deeper than the site's JSON depth limit lets through; nothing to add
				}
				path := "json"
				if top != nil {
					path = top.childPath()
					sc.flush(top) // a nested container breaks adjacency
				}
				stack = append(stack, &frame{path: path, isArray: t == '['})
			case '}', ']':
				sc.flush(top)
				stack = stack[:len(stack)-1]
				if len(stack) > 0 {
					stack[len(stack)-1].advance()
				}
			}
		case string:
			if top != nil && !top.isArray && !top.haveKey {
				top.key, top.haveKey = t, true
				continue
			}
			sc.scalar(top, t)
		case json.Number:
			sc.scalar(top, t.String())
		default: // true, false, null: not text an application would join
			if top != nil {
				sc.flush(top)
				top.advance()
			}
		}
	}
	return sc.finding
}

// scalar adds a value to the current run; a long value breaks it (CRS inspects it whole).
func (sc *scanner) scalar(top *frame, v string) {
	if top == nil {
		return
	}
	if len(v) > crossFieldMaxValue || v == "" {
		sc.flush(top)
	} else {
		top.run = append(top.run, scalar{path: top.childPath(), value: v})
	}
	top.advance()
}

// checkWindow tests one window of adjacent values.
func checkWindow(w []scalar) string {
	for _, sep := range []string{"", " "} {
		var b strings.Builder
		for i, s := range w {
			if i > 0 {
				b.WriteString(sep)
			}
			b.WriteString(s.value)
		}
		joined := b.String()
		if sqli, _ := libinjection.IsSQLi(joined); sqli && !anyPart(w, func(v string) bool { ok, _ := libinjection.IsSQLi(v); return ok }) {
			return "sqli: " + paths(w)
		}
		if libinjection.IsXSS(joined) && !anyPart(w, libinjection.IsXSS) {
			return "xss: " + paths(w)
		}
	}
	return ""
}

func anyPart(w []scalar, f func(string) bool) bool {
	for _, s := range w {
		if f(s.value) {
			return true
		}
	}
	return false
}

func paths(w []scalar) string {
	p := make([]string, len(w))
	for i, s := range w {
		p[i] = s.path
	}
	return strings.Join(p, " + ")
}
