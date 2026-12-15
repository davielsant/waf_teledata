package apischema

import (
	"net/url"
	"strings"
	"testing"
)

const petstore = `{
  "openapi": "3.0.3",
  "info": {"title": "shop", "version": "1"},
  "paths": {
    "/items": {
      "get": {"parameters": [
        {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}},
        {"name": "sort", "in": "query", "schema": {"type": "string", "enum": ["price", "name"]}},
        {"name": "tag", "in": "query", "schema": {"type": "array", "items": {"type": "string", "maxLength": 10}}},
        {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}
      ]},
      "post": {"requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Item"}}}}}
    },
    "/items/{id}": {
      "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}}],
      "get": {},
      "delete": {}
    },
    "/items/featured": {"get": {}},
    "/upload": {"post": {"requestBody": {"content": {"application/octet-stream": {}}}}}
  },
  "components": {"schemas": {
    "Item": {"type": "object", "required": ["name", "price"], "additionalProperties": false, "properties": {
      "name": {"type": "string", "minLength": 1, "maxLength": 40, "pattern": "^[A-Za-z0-9 ]+$"},
      "price": {"type": "number", "minimum": 0, "exclusiveMaximum": true, "maximum": 10000},
      "tags": {"type": "array", "maxItems": 3, "items": {"type": "string"}},
      "note": {"type": "string", "nullable": true, "format": "markdown"},
      "parent": {"$ref": "#/components/schemas/Item"},
      "kind": {"oneOf": [{"type": "string", "enum": ["book", "toy"]}, {"type": "integer"}]}
    }}
  }}
}`

func compile(t *testing.T) *API {
	t.Helper()
	a, err := Compile([]byte(petstore))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestValidRequests(t *testing.T) {
	a := compile(t)
	ok := []struct {
		method, path, query, ct, body string
	}{
		{"GET", "/items", "limit=10&sort=price&tag=a,b&tag=c", "", ""},
		{"GET", "/items", "unknown=1", "", ""}, // undeclared query parameters are allowed (OpenAPI)
		{"GET", "/items/42", "", "", ""},
		{"HEAD", "/items/42", "", "", ""},
		{"OPTIONS", "/items/42", "", "", ""},
		{"GET", "/items/featured", "", "", ""}, // literal route wins over /items/{id}
		{"DELETE", "/items/7", "", "", ""},
		{"POST", "/items", "", "application/json", `{"name":"Lego set","price":19.5,"tags":["a"],"note":null,"kind":"toy","parent":{"name":"Box","price":1}}`},
		{"POST", "/items", "", "application/json; charset=utf-8", `{"name":"Ball","price":0,"kind":3}`},
		{"POST", "/upload", "", "application/octet-stream", "\x00\x01binary"},
	}
	for _, c := range ok {
		q, _ := url.ParseQuery(c.query)
		if v := a.Validate(c.method, c.path, q, c.ct, []byte(c.body)); v != nil {
			t.Errorf("%s %s?%s %s: unexpected violation %v", c.method, c.path, c.query, c.body, v)
		}
	}
}

// Schema-violation tests (roadmap evidence for Phase 7).
func TestViolations(t *testing.T) {
	a := compile(t)
	cases := []struct {
		method, path, query, ct, body, want string
	}{
		{"GET", "/admin", "", "", "", "path: undeclared"},
		{"PUT", "/items/1", "", "", "", "method: undeclared"},
		{"GET", "/items/0", "", "", "", "path id: minimum"},
		{"GET", "/items/abc", "", "", "", "path id: type"},
		{"GET", "/items", "limit=1000", "", "", "query limit: maximum"},
		{"GET", "/items", "limit=1%20OR%201=1", "", "", "query limit: type"},
		{"GET", "/items", "sort=drop", "", "", "query sort: enum"},
		{"GET", "/items", "limit=1&limit=2", "", "", "query limit: repeated"},
		{"GET", "/items", "tag=averyveryverylongtag", "", "", "query tag/0: maxLength"},
		{"POST", "/items", "", "application/json", "", "body: required"},
		{"POST", "/items", "", "application/json", `{"name":"x"`, "body: invalid JSON"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":1} {}`, "body: invalid JSON"},
		{"POST", "/items", "", "application/json", `{"price":1}`, "body/name: required"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":"1"}`, "body/price: type"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":10000}`, "body/price: exclusiveMaximum"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":-1}`, "body/price: minimum"},
		{"POST", "/items", "", "application/json", `{"name":"x'; DROP TABLE items;--","price":1}`, "body/name: pattern"},
		{"POST", "/items", "", "application/json", `{"name":"","price":1}`, "body/name: minLength"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":1,"isAdmin":true}`, "body/isAdmin: additionalProperties"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":1,"tags":["a","b","c","d"]}`, "body/tags: maxItems"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":1,"kind":"car"}`, "body/kind: anyOf"},
		{"POST", "/items", "", "application/json", `{"name":"x","price":1,"parent":{"name":"y","price":1,"evil":1}}`, "body/parent/evil: additionalProperties"},
		{"POST", "/items", "", "application/json", `[1,2]`, "body: type"},
		{"POST", "/items", "", "application/x-www-form-urlencoded", "name=x&price=1", "body: media type"},
		{"GET", "/items/1", "", "application/json", `{"a":1}`, "body: undeclared"},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.query)
		v := a.Validate(c.method, c.path, q, c.ct, []byte(c.body))
		if v == nil || v.Error() != c.want {
			t.Errorf("%s %s?%s %q: got %v, want %q", c.method, c.path, c.query, c.body, v, c.want)
		}
	}
	// Violations never carry the request value.
	q, _ := url.ParseQuery("")
	v := a.Validate("POST", "/items", q, "application/json", []byte(`{"name":"secret-token-123","price":1,"x":1}`))
	if v == nil || strings.Contains(v.Error(), "secret-token") {
		t.Fatalf("violation leaks the value: %v", v)
	}
}

func TestDeepBodyIsBounded(t *testing.T) {
	doc := `{"openapi":"3.1.0","paths":{"/t":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/N"}}}}}}},
	  "components":{"schemas":{"N":{"type":["object","null"],"properties":{"n":{"$ref":"#/components/schemas/N"}}}}}}`
	a, err := Compile([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat(`{"n":`, 100) + "null" + strings.Repeat("}", 100)
	if v := a.Validate("POST", "/t", nil, "application/json", []byte(body)); v == nil || v.Keyword != "depth" {
		t.Fatalf("deep body: %v", v)
	}
	if v := a.Validate("POST", "/t", nil, "application/json", []byte(`{"n":{"n":null}}`)); v != nil {
		t.Fatalf("recursive schema: %v", v)
	}
}

func TestCompileErrorsAndWarnings(t *testing.T) {
	bad := map[string]string{
		"not json":        `openapi: 3.0.0`,
		"swagger 2":       `{"swagger":"2.0","paths":{"/a":{"get":{}}}}`,
		"no paths":        `{"openapi":"3.0.0","paths":{}}`,
		"remote ref":      `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"https://evil.example/s.json"}}}}}}}}`,
		"dangling ref":    `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/X"}}}}}}}}`,
		"backref pattern": `{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string","pattern":"(a)\\1"}}]}}}}`,
		"partial segment": `{"openapi":"3.0.0","paths":{"/a/file.{ext}":{"get":{}}}}`,
		"relative path":   `{"openapi":"3.0.0","paths":{"a":{"get":{}}}}`,
		"only extensions": `{"openapi":"3.0.0","paths":{"/a":{"x-foo":{}}}}`,
	}
	for name, doc := range bad {
		if _, err := Compile([]byte(doc)); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	a := compile(t)
	w := strings.Join(a.Warnings, "|")
	if !strings.Contains(w, "format not enforced: markdown") || !strings.Contains(w, "parameters not validated: in header") {
		t.Fatalf("warnings: %v", a.Warnings)
	}
}
