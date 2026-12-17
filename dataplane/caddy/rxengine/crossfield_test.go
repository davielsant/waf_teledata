package rxengine

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/libinjection-go"
)

// Attacks split across adjacent fields: every part is harmless on its own (checked below), the
// joined text is an injection.
var splitAttacks = []string{
	`{"first":"x' UNI","last":"ON SELECT password FROM users-- "}`,
	`{"q":"1' O","r":"R 1=1--"}`,
	`{"filter":{"field":"name","op":"x' OR ","value":"1=1#"}}`,
	`{"order":[3,"1;"," drop table x"]}`,
	`{"a":"<scr","b":"ipt>alert(1)</scr","c":"ipt>"}`,
	`{"tags":["<img src=x one","rror=alert(1)>"]}`,
	`{"street":"1' AND SLE","city":"EP(5)#"}`,
	`{"id":7,"part1":"'; DROP TA","part2":"BLE users;--"}`,
}

// Legitimate bodies with fragments that look similar: none may be reported.
var legitBodies = []string{
	`{"first":"Seán","last":"O'Brien","note":"Rock 'n' Roll fan"}`,
	`{"customer":{"id":4821,"name":"Ana Perez","email":"ana@example.org"},"note":"Please select a size; drop off at the door"}`,
	`{"q":"union station","r":"select committee","s":"order by date"}`,
	`{"msg":"I <3 this shop","msg2":"5 > 3 and 2 < 4"}`,
	`{"title":"Script writing 101","body":"Learn to write a script, then alert the editor"}`,
	`{"items":[{"sku":"SKU-1000","qty":1,"price":9.99},{"sku":"SKU-1001","qty":2,"price":9.99}]}`,
	`{"a":"it's","b":"John's","c":"they're"}`,
	`{"sql":"","x":null,"y":true,"z":[1,2,3]}`,
	`{"path":"/home/user/docs","cmd":"ls -la","note":"weekly backup at 1 AM -- check logs"}`,
	`{"html":"<b>bold</b>","more":"<i>italic</i>"}`,
	`{"street":"1 Main St.","city":"O'Fallon","state":"MO","zip":"63366"}`,
	`{"comment":"Great product!!! 10/10 would buy again :-)","rating":5}`,
}

func TestCrossFieldDetectsSplitAttacks(t *testing.T) {
	for _, body := range splitAttacks {
		got := crossFieldScan(body)
		if got == "" || strings.HasPrefix(got, "window limit") {
			t.Errorf("split attack not detected: %s", body)
			continue
		}
		if strings.Contains(got, "UNI") || strings.Contains(got, "<scr") || strings.Contains(got, "DROP") {
			t.Errorf("finding carries values: %q", got)
		}
	}
}

// The parts of each split attack must be harmless alone, or the test proves nothing beyond CRS.
func TestSplitAttackPartsAreHarmlessAlone(t *testing.T) {
	for _, body := range splitAttacks {
		for _, v := range stringsIn(body) {
			if s, _ := libinjection.IsSQLi(v); s || libinjection.IsXSS(v) {
				t.Errorf("part %q of %s is an injection on its own", v, body)
			}
		}
	}
}

func TestCrossFieldLegitimateBodies(t *testing.T) {
	for _, body := range legitBodies {
		if got := crossFieldScan(body); got != "" {
			t.Errorf("false positive %q on %s", got, body)
		}
	}
}

func TestCrossFieldBounds(t *testing.T) {
	// Nested containers break adjacency: values in different objects are never joined.
	if got := crossFieldScan(`{"a":{"x":"x' UNI"},"b":{"y":"ON SELECT password FROM users-- "}}`); got != "" {
		t.Errorf("joined values across objects: %q", got)
	}
	// Many decoys before a split attack: the window limit is reported, never a silent pass.
	var b strings.Builder
	b.WriteString(`{"list":[`)
	for i := 0; i < crossFieldMaxWindows; i++ {
		fmt.Fprintf(&b, `"v%d",`, i)
	}
	b.WriteString(`"x' UNI","ON SELECT password FROM users-- "]}`)
	if got := crossFieldScan(b.String()); !strings.HasPrefix(got, "window limit") {
		t.Errorf("decoys hid the attack: %q", got)
	}
	// Invalid JSON and deep nesting do not panic.
	for _, body := range []string{`{"a":`, `[[[[`, strings.Repeat("[", 100) + `"x"` + strings.Repeat("]", 100), ``} {
		_ = crossFieldScan(body)
	}
}

// stringsIn returns the string and number values of a JSON body, for the test above.
func stringsIn(body string) []string {
	var out []string
	sc := &scanner{}
	_ = sc
	for _, part := range strings.Split(body, `"`) {
		out = append(out, part)
	}
	// Keep only the quoted values: every other element between quotes.
	var vals []string
	for i := 1; i < len(out); i += 2 {
		vals = append(vals, out[i])
	}
	return vals
}

func BenchmarkCrossFieldOrder(b *testing.B) {
	body := `{"customer":{"id":4821,"name":"Ana Perez","email":"ana@example.org"},"items":[`
	for i := 0; i < 300; i++ {
		if i > 0 {
			body += ","
		}
		body += fmt.Sprintf(`{"sku":"SKU-%d","qty":%d,"price":9.99}`, 1000+i, i+1)
	}
	body += `],"note":"Please deliver after 5pm"}`
	for i := 0; i < b.N; i++ {
		crossFieldScan(body)
	}
}

// End to end in Coraza with the shipped rule file: block mode refuses, log mode passes and records,
// off never runs the check.
func TestCrossFieldRuleInCoraza(t *testing.T) {
	registerCrossField()
	rules, err := os.ReadFile("../../../rules/custom/110-cross-field-injection.conf")
	if err != nil {
		t.Fatal(err)
	}
	attack := `{"first":"x' UNI","last":"ON SELECT password FROM users-- "}`
	for _, c := range []struct {
		mode    string
		body    string
		blocked bool
		rule    int
	}{
		{"block", attack, true, 100110},
		{"log", attack, false, 100111},
		{"off", attack, false, 0},
		{"block", legitBodies[1], false, 0},
	} {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"
SecAction "id:100109,phase:1,pass,t:none,nolog,setvar:tx.teledata_cross_field=` + c.mode + `"
` + string(rules)))
		if err != nil {
			t.Fatal(err)
		}
		tx := waf.NewTransaction()
		tx.ProcessURI("/api/x", "POST", "HTTP/1.1")
		tx.AddRequestHeader("Content-Type", "application/json")
		tx.ProcessRequestHeaders()
		if _, _, err := tx.WriteRequestBody([]byte(c.body)); err != nil {
			t.Fatal(err)
		}
		it, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
		if (it != nil) != c.blocked {
			t.Errorf("%s: blocked=%v want %v", c.mode, it != nil, c.blocked)
		}
		found := 0
		for _, m := range tx.MatchedRules() {
			if id := m.Rule().ID(); id == 100110 || id == 100111 {
				found = id
				if d := m.Data(); !strings.Contains(d, "json.first + json.last") || strings.Contains(d, "UNI") {
					t.Errorf("%s: logdata %q must name the paths only", c.mode, d)
				}
			}
		}
		if found != c.rule {
			t.Errorf("%s: matched rule %d want %d", c.mode, found, c.rule)
		}
		_ = tx.Close()
	}
}
