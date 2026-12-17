package apischema

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Phase 10, L-043: header and cookie parameters, form and multipart bodies, formats, uniqueItems,
// multipleOf, not and oneOf.
const coverageSpec = `{"openapi":"3.1.0","paths":{
 "/items/{id}":{"put":{
   "parameters":[
     {"name":"id","in":"path","schema":{"type":"string","format":"uuid"}},
     {"name":"X-Request-Id","in":"header","required":true,"schema":{"type":"string","format":"uuid"}},
     {"name":"x-page","in":"header","schema":{"type":"integer","maximum":100}},
     {"name":"session","in":"cookie","required":true,"schema":{"type":"string","pattern":"^[a-f0-9]{8}$"}},
     {"name":"Authorization","in":"header","required":true,"schema":{"type":"string"}}],
   "requestBody":{"content":{
     "application/json":{"schema":{"type":"object","properties":{
        "email":{"type":"string","format":"email"},
        "when":{"type":"string","format":"date-time"},
        "day":{"type":"string","format":"date"},
        "at":{"type":"string","format":"time"},
        "ip":{"type":"string","format":"ipv4"},
        "ip6":{"type":"string","format":"ipv6"},
        "site":{"type":"string","format":"uri"},
        "host":{"type":"string","format":"hostname"},
        "blob":{"type":"string","format":"byte"},
        "small":{"type":"integer","format":"int32"},
        "tags":{"type":"array","items":{"type":"string"},"uniqueItems":true},
        "price":{"type":"number","multipleOf":0.01},
        "name":{"type":"string","not":{"pattern":"^admin"}},
        "pet":{"oneOf":[{"type":"object","properties":{"bark":{"type":"boolean"}},"required":["bark"]},
                        {"type":"object","properties":{"meow":{"type":"boolean"}},"required":["meow"]}]}}}},
     "application/x-www-form-urlencoded":{"schema":{"type":"object","required":["qty"],"additionalProperties":false,
        "properties":{"qty":{"type":"integer","minimum":1},"color":{"type":"array","items":{"enum":["red","blue"]}},"note":{"type":"string","maxLength":10}}}},
     "multipart/form-data":{"schema":{"type":"object","required":["title","file"],"additionalProperties":false,
        "properties":{"title":{"type":"string","maxLength":20},"file":{"type":"string","format":"binary","maxLength":100}}}}}}}}}}`

const itemID = "123e4567-e89b-42d3-a456-426614174000"

func check(t *testing.T, a *API, ct, body string, mut func(h http.Header)) *Violation {
	t.Helper()
	h := http.Header{}
	h.Set("X-Request-Id", itemID)
	h.Set("Cookie", "session=deadbeef; other=1")
	if mut != nil {
		mut(h)
	}
	return a.Check(Request{Method: "PUT", Path: "/items/" + itemID, Query: url.Values{}, Header: h, ContentType: ct, Body: []byte(body)})
}

func mustCompile(t *testing.T) *API {
	t.Helper()
	a, err := Compile([]byte(coverageSpec))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range a.Warnings {
		if strings.Contains(w, "uniqueItems") || strings.Contains(w, "multipleOf") || strings.Contains(w, "keyword not enforced: not") ||
			strings.Contains(w, "format not enforced: email") || strings.Contains(w, "in header") || strings.Contains(w, "in cookie") {
			t.Errorf("supported feature still warned: %s", w)
		}
	}
	return a
}

func TestHeaderAndCookieParameters(t *testing.T) {
	a := mustCompile(t)
	ok := `{"email":"ana@example.org"}`
	if v := check(t, a, "application/json", ok, nil); v != nil {
		t.Fatalf("valid request refused: %v", v)
	}
	cases := map[string]func(h http.Header){
		"header required": func(h http.Header) { h.Del("X-Request-Id") },
		"header format":   func(h http.Header) { h.Set("X-Request-Id", "not-a-uuid") },
		"header maximum":  func(h http.Header) { h.Set("X-Page", "500") },
		"cookie required": func(h http.Header) { h.Set("Cookie", "other=1") },
		"cookie pattern":  func(h http.Header) { h.Set("Cookie", "session=zzz") },
	}
	for name, mut := range cases {
		if v := check(t, a, "application/json", ok, mut); v == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(v.Error(), "zzz") || strings.Contains(v.Error(), "not-a-uuid") {
			t.Errorf("%s: violation carries the value: %s", name, v)
		}
	}
	// Authorization is ignored as a parameter (OpenAPI), never required by the validator.
	if v := check(t, a, "application/json", ok, func(h http.Header) { h.Del("Authorization") }); v != nil {
		t.Errorf("Authorization treated as a parameter: %v", v)
	}
}

func TestFormatsAndKeywords(t *testing.T) {
	a := mustCompile(t)
	good := map[string]string{
		"email": `"ana@example.org"`, "when": `"2026-12-17T10:00:00Z"`, "day": `"2026-12-17"`, "at": `"10:00:00+01:00"`,
		"ip": `"192.0.2.1"`, "ip6": `"2001:db8::1"`, "site": `"https://example.org/x"`, "host": `"api.example.org"`,
		"blob": `"aGVsbG8="`, "small": `2147483647`, "tags": `["a","b"]`, "price": `9.99`, "name": `"ana"`, "pet": `{"bark":true}`,
	}
	bad := map[string]string{
		"email": `"not-an-email"`, "when": `"2026-13-40T10:00:00Z"`, "day": `"17/12/2026"`, "at": `"25:00:00Z"`,
		"ip": `"2001:db8::1"`, "ip6": `"192.0.2.1"`, "site": `"/relative"`, "host": `"bad_host!"`,
		"blob": `"%%%"`, "small": `2147483648`, "tags": `["a","a"]`, "price": `9.999`, "name": `"admin1"`,
		"pet": `{"bark":true,"meow":true}`,
	}
	for k, v := range good {
		if vi := check(t, a, "application/json", `{"`+k+`":`+v+`}`, nil); vi != nil {
			t.Errorf("%s=%s refused: %v", k, v, vi)
		}
	}
	for k, v := range bad {
		if vi := check(t, a, "application/json", `{"`+k+`":`+v+`}`, nil); vi == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	// oneOf with no match is refused too.
	if vi := check(t, a, "application/json", `{"pet":{"moo":true}}`, nil); vi == nil || vi.Keyword != "oneOf" {
		t.Errorf("oneOf without a match: %v", vi)
	}
}

func TestFormBody(t *testing.T) {
	a := mustCompile(t)
	ct := "application/x-www-form-urlencoded"
	if v := check(t, a, ct, "qty=2&color=red&color=blue&note=hi", nil); v != nil {
		t.Fatalf("valid form refused: %v", v)
	}
	for name, body := range map[string]string{
		"missing required": "color=red",
		"type":             "qty=two",
		"minimum":          "qty=0",
		"enum in array":    "qty=1&color=green",
		"maxLength":        "qty=1&note=" + strings.Repeat("x", 11),
		"undeclared field": "qty=1&admin=true",
		"repeated scalar":  "qty=1&qty=2",
	} {
		if v := check(t, a, ct, body, nil); v == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMultipartBody(t *testing.T) {
	a := mustCompile(t)
	build := func(fields map[string]string, file string, extra int) (string, string) {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		for k, v := range fields {
			_ = w.WriteField(k, v)
		}
		if file != "" {
			fw, _ := w.CreateFormFile("file", "a.txt")
			_, _ = fw.Write([]byte(file))
		}
		for i := 0; i < extra; i++ {
			_ = w.WriteField("x", "1")
		}
		_ = w.Close()
		return w.FormDataContentType(), b.String()
	}
	ct, body := build(map[string]string{"title": "hello"}, "content", 0)
	if v := check(t, a, ct, body, nil); v != nil {
		t.Fatalf("valid multipart refused: %v", v)
	}
	for name, c := range map[string]struct {
		f     map[string]string
		file  string
		extra int
	}{
		"missing file":     {map[string]string{"title": "hello"}, "", 0},
		"title too long":   {map[string]string{"title": strings.Repeat("t", 21)}, "c", 0},
		"file too long":    {map[string]string{"title": "hello"}, strings.Repeat("f", 101), 0},
		"undeclared field": {map[string]string{"title": "hello", "admin": "1"}, "c", 0},
		"too many parts":   {map[string]string{"title": "hello"}, "c", maxParts + 1},
	} {
		ct, body := build(c.f, c.file, c.extra)
		if v := check(t, a, ct, body, nil); v == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if v := check(t, a, "multipart/form-data", "garbage", nil); v == nil {
		t.Error("multipart without a boundary accepted")
	}
}

// The Phase 7 entry point still works (no headers: header and cookie parameters not checked).
func TestValidateCompatibility(t *testing.T) {
	a := mustCompile(t)
	if v := a.Validate("PUT", "/items/"+itemID, url.Values{}, "application/json", []byte(`{"email":"ana@example.org"}`)); v != nil {
		t.Fatalf("Validate: %v", v)
	}
}
