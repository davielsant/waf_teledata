package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"

	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

// The site's limits cannot be bypassed with nested JSON, duplicate keys, repeated parameters or a
// large body: each is refused before inspection, never passed uninspected (L-015). The product's
// own directives are used, with an empty CRS (the limits do not depend on it).
func limitsWAF(t *testing.T) coraza.WAF {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"crs/crs-setup.conf.example":           "# empty\n",
		"crs/rules/000-empty.conf":             "# empty\n",
		"bundle/rules/000-empty.conf":          "# empty\n",
		"bundle/rules/sites/s/before-crs.conf": "# none\n",
		"bundle/rules/sites/s/after-crs.conf":  "# none\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rec, _ := filepath.Abs("../../../dataplane/caddy/coraza.conf-recommended")
	site := sitecfg.Site{Name: "s", Hosts: []string{"s.test"}, Mode: sitecfg.ModeBlock, ParanoiaLevel: 1, MaxBodyBytes: 4096, MaxArgs: 50, InspectMax: 4}
	d, err := sitecfg.CorazaDirectives(site, sitecfg.DirectiveOptions{BundleDir: filepath.Join(dir, "bundle"), Recommended: rec, CRSDir: filepath.Join(dir, "crs"), Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(d))
	if err != nil {
		t.Fatal(err)
	}
	return waf
}

func status(waf coraza.WAF, uri, ctype, body string) int {
	tx := waf.NewTransaction()
	defer tx.Close()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	tx.ProcessURI(uri, method, "HTTP/1.1")
	if ctype != "" {
		tx.AddRequestHeader("Content-Type", ctype)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it.Status
	}
	if body != "" {
		if it, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
			return -1
		} else if it != nil {
			return it.Status
		}
	}
	if it, err := tx.ProcessRequestBody(); err != nil {
		return -1
	} else if it != nil {
		return it.Status
	}
	return 200
}

func TestLimitsCannotBeBypassed(t *testing.T) {
	waf := limitsWAF(t)
	nested := func(depth int) string {
		return strings.Repeat(`{"a":`, depth) + `1` + strings.Repeat("}", depth)
	}
	dupKeys := `{` + strings.Repeat(`"k":1,`, 60) + `"k":1}`
	var deepArgs strings.Builder
	deepArgs.WriteString(`{"o":[`)
	for i := 0; i < 60; i++ {
		if i > 0 {
			deepArgs.WriteString(",")
		}
		fmt.Fprintf(&deepArgs, `{"x":{"y":%d}}`, i)
	}
	deepArgs.WriteString(`]}`)
	query := "/?" + strings.TrimSuffix(strings.Repeat("a=1&", 60), "&")
	cases := []struct {
		name, uri, ctype, body string
		want                   int
	}{
		{"ordinary JSON passes", "/", "application/json", `{"a":{"b":[1,2,3]}}`, 200},
		{"JSON at the depth limit passes", "/", "application/json", nested(sitecfg.MaxJSONDepth - 1), 200},
		{"JSON deeper than the limit", "/", "application/json", nested(sitecfg.MaxJSONDepth + 5), 400},
		{"duplicate JSON keys counted", "/", "application/json", dupKeys, 400},
		{"nested JSON arguments counted", "/", "application/json", deepArgs.String(), 400},
		{"repeated query parameters counted", query, "", "", 400},
		{"repeated form fields counted", "/", "application/x-www-form-urlencoded", strings.Repeat("f=1&", 60) + "f=1", 400},
		{"body over the site limit", "/", "application/json", `{"a":"` + strings.Repeat("x", 5000) + `"}`, 413},
		{"+json media type parsed as JSON", "/", "application/vnd.api+json", nested(sitecfg.MaxJSONDepth + 5), 400},
	}
	for _, c := range cases {
		if got := status(waf, c.uri, c.ctype, c.body); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
}
