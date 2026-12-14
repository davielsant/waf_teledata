package rxengine

import (
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Differential test: RE2 and Go's regexp must agree on match/no-match for the same (?sm) pattern.
func TestRE2AgreesWithGoRegexp(t *testing.T) {
	patterns := []string{
		`(?i)\bunion\b.{0,100}\bselect\b`,
		`(?i)<script[^>]*>`,
		`^[\d.:]+$`,
		`(?:\.\./|\.\.\\)`,
		`(?i)(?:;|\|)\s*(?:cat|wget|curl)\b`,
		`^Upload$`,
	}
	values := []string{
		"1 UNION SELECT a", "union\nselect", "<ScRiPt src=x>", "10.0.0.1", "10.0.0.1x",
		"../../etc/passwd", `..\win.ini`, "a; cat /etc/passwd", "x | wget http://h", "Upload", "Upload\nmore",
		"", "plain text", "日本語", "🙂",
	}
	for _, p := range patterns {
		goRe := regexp.MustCompile("(?sm)" + p)
		op, err := newRE2RX(optionsFor(p))
		if err != nil {
			t.Fatalf("compile %q: %v", p, err)
		}
		for _, v := range values {
			want := goRe.MatchString(v)
			if got := op.(*re2rx).re.MatchString(v); got != want {
				t.Errorf("pattern %q value %q: re2=%v go=%v", p, v, got, want)
			}
		}
	}
}

func TestBinaryPatternUsesLatin1(t *testing.T) {
	if !matchesArbitraryBytes(`\xff\xfe`) {
		t.Fatal(`\xff\xfe must be treated as arbitrary bytes`)
	}
	if matchesArbitraryBytes(`abc\x41`) {
		t.Fatal(`\x41 is valid UTF-8`)
	}
	op, err := newRE2RX(optionsFor(`\xff\xfe`))
	if err != nil {
		t.Fatal(err)
	}
	if !op.(*re2rx).re.MatchString("a\xff\xfeb") {
		t.Fatal("latin1 pattern must match raw bytes")
	}
}

func optionsFor(p string) plugintypes.OperatorOptions {
	return plugintypes.OperatorOptions{Arguments: p}
}

// End to end through a WAF: the registered operator blocks and passes like the default one.
func TestWAFWithRE2Operator(t *testing.T) {
	registerRE2()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule ARGS "@rx (?i)union\s+select" "id:1,phase:1,deny,status:403,capture,setvar:tx.c=%{TX.0}"
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		uri     string
		blocked bool
	}{{"/?q=1+UNION+SELECT+x", true}, {"/?q=hello", false}} {
		tx := waf.NewTransaction()
		tx.ProcessURI(c.uri, "GET", "HTTP/1.1")
		it := tx.ProcessRequestHeaders()
		if (it != nil) != c.blocked {
			t.Errorf("%s: blocked=%v want %v", c.uri, it != nil, c.blocked)
		}
		if err := tx.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
