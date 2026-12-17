package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/davielsant/waf_teledata/dataplane/apischema"
)

const yamlDoc = `openapi: 3.0.3
paths:
  /items:
    get:
      parameters:
        - name: limit
          in: query
          schema: {type: integer, maximum: 100}
        - name: X-Trace
          in: header
          schema: {type: string, format: uuid}
`

// YAML is converted to the JSON the proxy reads; the result compiles and validates like a JSON
// document. Aliases, oversized and malformed documents are refused.
func TestOpenAPIYAMLConversion(t *testing.T) {
	doc, err := toJSONDocument(yamlDoc)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(doc, &v); err != nil || v["openapi"] != "3.0.3" {
		t.Fatalf("converted document: %s (%v)", doc, err)
	}
	a, err := apischema.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	if vi := a.Validate("GET", "/items", map[string][]string{"limit": {"500"}}, "", nil); vi == nil || vi.Keyword != "maximum" {
		t.Fatalf("converted document does not validate: %v", vi)
	}
	if _, err := toJSONDocument(`{"openapi":"3.1.0","paths":{"/a":{"get":{}}}}`); err != nil {
		t.Errorf("JSON document refused: %v", err)
	}
	bomb := "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
	for name, d := range map[string]string{
		"alias bomb":   bomb,
		"anchor":       "openapi: 3.0.3\nx: &x 1\n",
		"too large":    "openapi: 3.0.3\nx: \"" + strings.Repeat("a", maxOpenAPIDoc) + "\"\n",
		"invalid YAML": "openapi: [3.0.3\n",
		"invalid JSON": "{\"openapi\": ",
	} {
		if _, err := toJSONDocument(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
