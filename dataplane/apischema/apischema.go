// Package apischema compiles an OpenAPI 3.0/3.1 document (JSON) into a request validator for the
// waf_api handler (ADR-0014). It is a positive model of an API: declared paths and methods; path,
// query, header and cookie parameters; JSON, form (application/x-www-form-urlencoded) and multipart
// (multipart/form-data) request bodies, checked against a documented subset of JSON Schema.
//
// Supported schema keywords: type (and 3.0 nullable), enum, const, minLength, maxLength, pattern
// (RE2), minimum, maximum, exclusiveMinimum, exclusiveMaximum (3.0 boolean and 3.1 numeric forms),
// multipleOf (exact decimal arithmetic), items, minItems, maxItems, uniqueItems, properties, required,
// additionalProperties, allOf, anyOf, oneOf (exactly one), not, and the formats email, date-time,
// date, time, uuid, ipv4, ipv6, uri, hostname, byte, int32 and int64. Local $ref (#/...) is resolved,
// recursive schemas included. Anything else is ignored and listed in Warnings (Phase 10, L-043), so
// an operator sees what is not enforced. Violations name the location and the keyword, never the
// value (CLAUDE.md rule 10).
package apischema

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits on what a document may declare, so a document cannot make the proxy slow to load.
const (
	MaxOperations = 2000
	MaxSchemas    = 20000
	MaxPattern    = 1000
	maxDepth      = 64 // nesting checked in a request body
	maxParts      = 1000
)

// Schema is a compiled JSON Schema subset.
type Schema struct {
	types          map[string]bool // empty: any type
	nullable       bool
	enum           []string // canonical JSON of the allowed values
	minLen, maxLen *int
	pattern        *regexp.Regexp
	min, max       *float64
	exMin, exMax   *float64
	items          *Schema
	minIt, maxIt   *int
	props          map[string]*Schema
	required       []string
	additional     *Schema
	noAdditional   bool
	allOf, anyOf   []*Schema
	oneOf          []*Schema
	not            *Schema
	unique         bool
	multipleOf     *big.Rat
	format         string // a supported format, "" otherwise
}

type param struct {
	name     string
	in       string // path | query | header | cookie
	required bool
	schema   *Schema
}

type operation struct {
	path, query  map[string]*param
	header       map[string]*param // canonical header name
	cookie       map[string]*param
	body         *Schema
	bodyRequired bool
	jsonBody     bool    // a JSON media type is declared
	form         *Schema // application/x-www-form-urlencoded
	multipart    *Schema // multipart/form-data
	otherBody    bool    // another media type is declared (not validated)
}

type route struct {
	segs     []string // literal segment, or "" for a parameter
	names    []string // parameter name per segment ("" for literals)
	literals int
	ops      map[string]*operation
}

// API is a compiled document.
type API struct {
	routes   []*route
	Warnings []string
}

// Violation describes why a request does not match the document.
type Violation struct {
	Where   string // path, method, query <name>, body <JSON pointer>
	Keyword string // undeclared, required, type, maximum, ...
}

func (v *Violation) Error() string { return v.Where + ": " + v.Keyword }

type compiler struct {
	root     map[string]any
	memo     map[string]*Schema
	count    int
	ignored  map[string]bool
	formats  map[string]bool
	unsupPar map[string]bool
}

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch"}

// Compile parses and compiles an OpenAPI document.
func Compile(doc []byte) (*API, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("openapi: not a JSON document: %w", err)
	}
	v, _ := root["openapi"].(string)
	if !strings.HasPrefix(v, "3.0") && !strings.HasPrefix(v, "3.1") {
		return nil, fmt.Errorf("openapi: version %q unsupported (3.0 or 3.1 required)", v)
	}
	paths, ok := root["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		return nil, fmt.Errorf("openapi: no paths")
	}
	c := &compiler{root: root, memo: map[string]*Schema{}, ignored: map[string]bool{}, formats: map[string]bool{}, unsupPar: map[string]bool{}}
	api := &API{}
	nops := 0
	tmpls := make([]string, 0, len(paths))
	for t := range paths {
		tmpls = append(tmpls, t)
	}
	sort.Strings(tmpls)
	for _, t := range tmpls {
		item, err := c.object(paths[t], "paths "+t)
		if err != nil {
			return nil, err
		}
		rt, err := newRoute(t)
		if err != nil {
			return nil, err
		}
		shared, err := c.params(item["parameters"], "paths "+t)
		if err != nil {
			return nil, err
		}
		for _, m := range methods {
			raw, ok := item[m]
			if !ok {
				continue
			}
			if nops++; nops > MaxOperations {
				return nil, fmt.Errorf("openapi: more than %d operations", MaxOperations)
			}
			op, err := c.operation(raw, shared, m+" "+t)
			if err != nil {
				return nil, err
			}
			for _, n := range rt.names {
				if n != "" && op.path[n] == nil {
					op.path[n] = &param{name: n, in: "path", required: true} // declared in the template only: any string
				}
			}
			rt.ops[strings.ToUpper(m)] = op
		}
		if len(rt.ops) > 0 {
			api.routes = append(api.routes, rt)
		}
	}
	if len(api.routes) == 0 {
		return nil, fmt.Errorf("openapi: no operations")
	}
	// More literal segments first: /users/me wins over /users/{id}.
	sort.SliceStable(api.routes, func(i, j int) bool { return api.routes[i].literals > api.routes[j].literals })
	for k := range c.ignored {
		api.Warnings = append(api.Warnings, "keyword not enforced: "+k)
	}
	for k := range c.formats {
		api.Warnings = append(api.Warnings, "format not enforced: "+k)
	}
	for k := range c.unsupPar {
		api.Warnings = append(api.Warnings, "parameters not validated: in "+k)
	}
	sort.Strings(api.Warnings)
	return api, nil
}

var segRE = regexp.MustCompile(`^\{([A-Za-z0-9_.-]{1,64})\}$`)

func newRoute(t string) (*route, error) {
	if !strings.HasPrefix(t, "/") {
		return nil, fmt.Errorf("openapi: path %q must start with /", t)
	}
	rt := &route{ops: map[string]*operation{}}
	for _, s := range strings.Split(strings.Trim(t, "/"), "/") {
		if m := segRE.FindStringSubmatch(s); m != nil {
			rt.segs, rt.names = append(rt.segs, ""), append(rt.names, m[1])
			continue
		}
		if strings.ContainsAny(s, "{}") {
			return nil, fmt.Errorf("openapi: path %q: only whole-segment parameters are supported", t)
		}
		rt.segs, rt.names = append(rt.segs, s), append(rt.names, "")
		rt.literals++
	}
	return rt, nil
}

// resolve follows local $ref chains and returns the target and the last reference followed.
func (c *compiler) resolve(v any, where string) (any, string, error) {
	ref := ""
	for i := 0; i < 32; i++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v, ref, nil
		}
		r, ok := m["$ref"].(string)
		if !ok {
			return v, ref, nil
		}
		if !strings.HasPrefix(r, "#/") {
			return nil, "", fmt.Errorf("openapi: %s: only local $ref is supported (%q)", where, r)
		}
		ref = r
		var cur any = c.root
		for _, tok := range strings.Split(r[2:], "/") {
			tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
			obj, ok := cur.(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("openapi: %s: unresolved $ref %q", where, r)
			}
			if cur, ok = obj[tok]; !ok {
				return nil, "", fmt.Errorf("openapi: %s: unresolved $ref %q", where, r)
			}
		}
		v = cur
	}
	return nil, "", fmt.Errorf("openapi: %s: $ref chain too long", where)
}

func (c *compiler) object(v any, where string) (map[string]any, error) {
	v, _, err := c.resolve(v, where)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("openapi: %s: object expected", where)
	}
	return m, nil
}

func (c *compiler) params(v any, where string) ([]*param, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("openapi: %s: parameters must be a list", where)
	}
	var out []*param
	for i, raw := range list {
		p, err := c.object(raw, fmt.Sprintf("%s parameter %d", where, i))
		if err != nil {
			return nil, err
		}
		name, _ := p["name"].(string)
		loc, _ := p["in"].(string)
		if name == "" {
			return nil, fmt.Errorf("openapi: %s parameter %d: no name", where, i)
		}
		if loc != "path" && loc != "query" && loc != "header" && loc != "cookie" {
			c.unsupPar[loc] = true
			continue
		}
		if loc == "header" {
			// OpenAPI: Accept, Content-Type and Authorization are described elsewhere and ignored here.
			switch strings.ToLower(name) {
			case "accept", "content-type", "authorization":
				continue
			}
			name = http.CanonicalHeaderKey(name)
		}
		req, _ := p["required"].(bool)
		s, err := c.schema(p["schema"], where+" parameter "+name, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, &param{name: name, in: loc, required: req || loc == "path", schema: s})
	}
	return out, nil
}

func (c *compiler) operation(raw any, shared []*param, where string) (*operation, error) {
	o, err := c.object(raw, where)
	if err != nil {
		return nil, err
	}
	op := &operation{path: map[string]*param{}, query: map[string]*param{}, header: map[string]*param{}, cookie: map[string]*param{}}
	own, err := c.params(o["parameters"], where)
	if err != nil {
		return nil, err
	}
	for _, p := range append(append([]*param{}, shared...), own...) { // operation parameters override path-level ones
		switch p.in {
		case "path":
			op.path[p.name] = p
		case "header":
			op.header[p.name] = p
		case "cookie":
			op.cookie[p.name] = p
		default:
			op.query[p.name] = p
		}
	}
	if rb, ok := o["requestBody"]; ok {
		b, err := c.object(rb, where+" requestBody")
		if err != nil {
			return nil, err
		}
		op.bodyRequired, _ = b["required"].(bool)
		content, _ := b["content"].(map[string]any)
		for mt, raw := range content {
			base := strings.ToLower(strings.TrimSpace(strings.Split(mt, ";")[0]))
			if base == "application/json" || (strings.HasPrefix(base, "application/") && strings.HasSuffix(base, "+json")) {
				m, err := c.object(raw, where+" "+mt)
				if err != nil {
					return nil, err
				}
				if op.body, err = c.schema(m["schema"], where+" body", 0); err != nil {
					return nil, err
				}
				op.jsonBody = true
				continue
			}
			if base == "application/x-www-form-urlencoded" || base == "multipart/form-data" {
				m, err := c.object(raw, where+" "+mt)
				if err != nil {
					return nil, err
				}
				s, err := c.schema(m["schema"], where+" body", 0)
				if err != nil {
					return nil, err
				}
				if base == "multipart/form-data" {
					op.multipart = s
				} else {
					op.form = s
				}
				continue
			}
			op.otherBody = true
		}
	}
	return op, nil
}

func intPtr(v any) (*int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return nil, false
	}
	i, err := strconv.Atoi(n.String())
	if err != nil || i < 0 {
		return nil, false
	}
	return &i, true
}

func floatPtr(v any) (*float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return nil, false
	}
	f, err := n.Float64()
	if err != nil {
		return nil, false
	}
	return &f, true
}

// canonical renders a JSON value with numbers normalized, for enum and const comparison.
func canonical(v any) string {
	switch x := v.(type) {
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return strconv.FormatFloat(f, 'g', -1, 64)
		}
		return x.String()
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = canonical(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			kb, _ := json.Marshal(k)
			parts[i] = string(kb) + ":" + canonical(x[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

var known = map[string]bool{"type": true, "nullable": true, "enum": true, "const": true, "minLength": true, "maxLength": true, "pattern": true,
	"minimum": true, "maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true, "items": true, "minItems": true, "maxItems": true,
	"properties": true, "required": true, "additionalProperties": true, "allOf": true, "anyOf": true, "oneOf": true, "format": true,
	"uniqueItems": true, "multipleOf": true, "not": true,
	// Annotations: no effect on validation.
	"title": true, "description": true, "example": true, "examples": true, "default": true, "deprecated": true, "readOnly": true,
	"writeOnly": true, "xml": true, "externalDocs": true, "discriminator": true, "$schema": true, "$id": true, "$comment": true}

func (c *compiler) schema(v any, where string, depth int) (*Schema, error) {
	if v == nil {
		return &Schema{}, nil // no schema: anything
	}
	if depth > 64 {
		return nil, fmt.Errorf("openapi: %s: schema nested too deeply", where)
	}
	target, ref, err := c.resolve(v, where)
	if err != nil {
		return nil, err
	}
	if ref != "" {
		if s, ok := c.memo[ref]; ok {
			return s, nil // compiled, or being compiled (recursion)
		}
	}
	if b, ok := target.(bool); ok { // 3.1: true accepts anything, false nothing
		s := &Schema{}
		if !b {
			s.anyOf = []*Schema{{types: map[string]bool{"__never": true}}}
		}
		return s, nil
	}
	m, ok := target.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("openapi: %s: schema must be an object", where)
	}
	if c.count++; c.count > MaxSchemas {
		return nil, fmt.Errorf("openapi: more than %d schemas", MaxSchemas)
	}
	s := &Schema{}
	if ref != "" {
		c.memo[ref] = s
	}
	for k := range m {
		if !known[k] && !strings.HasPrefix(k, "x-") {
			c.ignored[k] = true
		}
	}
	if f, ok := m["format"].(string); ok {
		if supportedFormats[f] {
			s.format = f
		} else if f != "binary" && f != "float" && f != "double" && f != "password" {
			c.formats[f] = true // binary, float, double, password: nothing to check
		}
	}
	s.unique, _ = m["uniqueItems"].(bool)
	if n, ok := m["multipleOf"].(json.Number); ok {
		r, ok := new(big.Rat).SetString(n.String())
		if !ok || r.Sign() <= 0 {
			return nil, fmt.Errorf("openapi: %s: multipleOf must be a positive number", where)
		}
		s.multipleOf = r
	}
	if nt, ok := m["not"]; ok {
		if s.not, err = c.schema(nt, where+"/not", depth+1); err != nil {
			return nil, err
		}
	}
	switch t := m["type"].(type) {
	case string:
		s.types = map[string]bool{t: true}
	case []any:
		s.types = map[string]bool{}
		for _, x := range t {
			if n, ok := x.(string); ok {
				s.types[n] = true
			}
		}
	}
	s.nullable, _ = m["nullable"].(bool)
	if e, ok := m["enum"].([]any); ok {
		for _, x := range e {
			s.enum = append(s.enum, canonical(x))
		}
	}
	if x, ok := m["const"]; ok {
		s.enum = []string{canonical(x)}
	}
	s.minLen, _ = intPtr(m["minLength"])
	s.maxLen, _ = intPtr(m["maxLength"])
	if p, ok := m["pattern"].(string); ok {
		if len(p) > MaxPattern {
			return nil, fmt.Errorf("openapi: %s: pattern longer than %d", where, MaxPattern)
		}
		if s.pattern, err = regexp.Compile(p); err != nil {
			return nil, fmt.Errorf("openapi: %s: pattern not supported by RE2: %v", where, err)
		}
	}
	s.min, _ = floatPtr(m["minimum"])
	s.max, _ = floatPtr(m["maximum"])
	if b, ok := m["exclusiveMinimum"].(bool); ok && b { // 3.0
		s.exMin, s.min = s.min, nil
	} else if f, ok := floatPtr(m["exclusiveMinimum"]); ok { // 3.1
		s.exMin = f
	}
	if b, ok := m["exclusiveMaximum"].(bool); ok && b {
		s.exMax, s.max = s.max, nil
	} else if f, ok := floatPtr(m["exclusiveMaximum"]); ok {
		s.exMax = f
	}
	s.minIt, _ = intPtr(m["minItems"])
	s.maxIt, _ = intPtr(m["maxItems"])
	if it, ok := m["items"]; ok {
		if s.items, err = c.schema(it, where+"/items", depth+1); err != nil {
			return nil, err
		}
	}
	if props, ok := m["properties"].(map[string]any); ok {
		s.props = map[string]*Schema{}
		for name, ps := range props {
			if s.props[name], err = c.schema(ps, where+"/"+name, depth+1); err != nil {
				return nil, err
			}
		}
	}
	if req, ok := m["required"].([]any); ok {
		for _, x := range req {
			if n, ok := x.(string); ok {
				s.required = append(s.required, n)
			}
		}
	}
	switch ap := m["additionalProperties"].(type) {
	case bool:
		s.noAdditional = !ap
	case map[string]any:
		if s.additional, err = c.schema(ap, where+"/additionalProperties", depth+1); err != nil {
			return nil, err
		}
	}
	for _, kw := range []string{"allOf", "anyOf", "oneOf"} {
		list, ok := m[kw].([]any)
		if !ok {
			continue
		}
		subs := make([]*Schema, 0, len(list))
		for i, x := range list {
			sub, err := c.schema(x, fmt.Sprintf("%s/%s/%d", where, kw, i), depth+1)
			if err != nil {
				return nil, err
			}
			subs = append(subs, sub)
		}
		switch kw {
		case "allOf":
			s.allOf = subs
		case "anyOf":
			s.anyOf = subs
		default:
			s.oneOf = subs
		}
	}
	return s, nil
}

// ---- validation ----

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case json.Number:
		if _, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return "integer"
		}
		if f, err := x.Float64(); err == nil && f == math.Trunc(f) && !math.IsInf(f, 0) {
			return "integer"
		}
		return "number"
	}
	return "unknown"
}

func (s *Schema) typeOK(t string) bool {
	if len(s.types) == 0 {
		return true
	}
	if s.types[t] || (t == "integer" && s.types["number"]) || (t == "null" && s.nullable) {
		return true
	}
	return false
}

// validate checks v against s; where is a JSON pointer.
func (s *Schema) validate(v any, where string, depth int) *Violation {
	if depth > maxDepth {
		return &Violation{where, "depth"}
	}
	t := jsonType(v)
	if !s.typeOK(t) {
		return &Violation{where, "type"}
	}
	if t == "null" && s.nullable {
		return nil
	}
	if len(s.enum) > 0 {
		c := canonical(v)
		found := false
		for _, e := range s.enum {
			if e == c {
				found = true
				break
			}
		}
		if !found {
			return &Violation{where, "enum"}
		}
	}
	switch x := v.(type) {
	case string:
		n := utf8.RuneCountInString(x)
		if s.minLen != nil && n < *s.minLen {
			return &Violation{where, "minLength"}
		}
		if s.maxLen != nil && n > *s.maxLen {
			return &Violation{where, "maxLength"}
		}
		if s.pattern != nil && !s.pattern.MatchString(x) {
			return &Violation{where, "pattern"}
		}
		if s.format != "" && !formatOK(s.format, x) {
			return &Violation{where, "format " + s.format}
		}
	case json.Number:
		f, _ := x.Float64()
		switch {
		case s.min != nil && f < *s.min:
			return &Violation{where, "minimum"}
		case s.max != nil && f > *s.max:
			return &Violation{where, "maximum"}
		case s.exMin != nil && f <= *s.exMin:
			return &Violation{where, "exclusiveMinimum"}
		case s.exMax != nil && f >= *s.exMax:
			return &Violation{where, "exclusiveMaximum"}
		}
		if s.multipleOf != nil {
			r, ok := new(big.Rat).SetString(x.String())
			if !ok || !new(big.Rat).Quo(r, s.multipleOf).IsInt() {
				return &Violation{where, "multipleOf"}
			}
		}
		if (s.format == "int32" || s.format == "int64") && !intFormatOK(s.format, x) {
			return &Violation{where, "format " + s.format}
		}
	case []any:
		if s.minIt != nil && len(x) < *s.minIt {
			return &Violation{where, "minItems"}
		}
		if s.maxIt != nil && len(x) > *s.maxIt {
			return &Violation{where, "maxItems"}
		}
		if s.items != nil {
			for i, e := range x {
				if vi := s.items.validate(e, where+"/"+strconv.Itoa(i), depth+1); vi != nil {
					return vi
				}
			}
		}
		if s.unique {
			seen := make(map[string]bool, len(x))
			for _, e := range x {
				c := canonical(e)
				if seen[c] {
					return &Violation{where, "uniqueItems"}
				}
				seen[c] = true
			}
		}
	case map[string]any:
		for _, r := range s.required {
			if _, ok := x[r]; !ok {
				return &Violation{where + "/" + pointerEscape(r), "required"}
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // the first violation found is the same on every run
		for _, k := range keys {
			p := where + "/" + pointerEscape(k)
			if ps, ok := s.props[k]; ok {
				if vi := ps.validate(x[k], p, depth+1); vi != nil {
					return vi
				}
				continue
			}
			if s.noAdditional {
				return &Violation{p, "additionalProperties"}
			}
			if s.additional != nil {
				if vi := s.additional.validate(x[k], p, depth+1); vi != nil {
					return vi
				}
			}
		}
	}
	for _, sub := range s.allOf {
		if vi := sub.validate(v, where, depth+1); vi != nil {
			return vi
		}
	}
	if len(s.anyOf) > 0 {
		for _, sub := range s.anyOf {
			if sub.validate(v, where, depth+1) == nil {
				return nil
			}
		}
		return &Violation{where, "anyOf"}
	}
	if len(s.oneOf) > 0 {
		n := 0
		for _, sub := range s.oneOf {
			if sub.validate(v, where, depth+1) == nil {
				n++
			}
		}
		if n != 1 {
			return &Violation{where, "oneOf"}
		}
	}
	if s.not != nil && s.not.validate(v, where, depth+1) == nil {
		return &Violation{where, "not"}
	}
	return nil
}

var supportedFormats = map[string]bool{"email": true, "date-time": true, "date": true, "time": true, "uuid": true, "ipv4": true,
	"ipv6": true, "uri": true, "hostname": true, "byte": true, "int32": true, "int64": true}

var (
	emailRE    = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	uuidRE     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hostnameRE = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	timeRE     = regexp.MustCompile(`^\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$`)
)

// formatOK checks a string against a supported format (RFC 3339 for date-time, date and time).
func formatOK(format, s string) bool {
	switch format {
	case "email":
		return len(s) <= 254 && emailRE.MatchString(s)
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, s)
		return err == nil
	case "date":
		_, err := time.Parse("2006-01-02", s)
		return err == nil
	case "time":
		if !timeRE.MatchString(s) {
			return false
		}
		_, err := time.Parse("15:04:05", s[:8])
		return err == nil
	case "uuid":
		return uuidRE.MatchString(s)
	case "ipv4":
		ip := net.ParseIP(s)
		return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
	case "ipv6":
		return strings.Contains(s, ":") && net.ParseIP(s) != nil
	case "uri":
		u, err := url.Parse(s)
		return err == nil && u.IsAbs()
	case "hostname":
		return len(s) <= 253 && hostnameRE.MatchString(s)
	case "byte":
		_, err := base64.StdEncoding.DecodeString(s)
		return err == nil
	}
	return true // int32/int64 apply to numbers
}

func intFormatOK(format string, n json.Number) bool {
	bits := 64
	if format == "int32" {
		bits = 32
	}
	_, err := strconv.ParseInt(n.String(), 10, bits)
	return err == nil
}

// checkHeaders validates declared header and cookie parameters.
func checkHeaders(op *operation, h http.Header) *Violation {
	names := make([]string, 0, len(op.header))
	for n := range op.header {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if vi := op.header[n].check(h.Values(n), "header "+pointerEscape(n)); vi != nil {
			return vi
		}
	}
	if len(op.cookie) == 0 {
		return nil
	}
	jar := map[string][]string{}
	for _, c := range (&http.Request{Header: h}).Cookies() {
		jar[c.Name] = append(jar[c.Name], c.Value)
	}
	names = names[:0]
	for n := range op.cookie {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if vi := op.cookie[n].check(jar[n], "cookie "+pointerEscape(n)); vi != nil {
			return vi
		}
	}
	return nil
}

// formValidate builds the object a form body describes (strings coerced to each property's type,
// repeated fields as arrays when the property is an array) and validates it. files holds the
// multipart file fields (their content is a string for validation).
func formValidate(s *Schema, values url.Values, files map[string][]string) *Violation {
	obj := map[string]any{}
	add := func(k string, vs []string) *Violation {
		ps := s.props[k]
		if ps == nil {
			ps = s.additional
		}
		if ps == nil {
			ps = &Schema{}
		}
		if ps.types["array"] {
			item := ps.items
			if item == nil {
				item = &Schema{}
			}
			arr := make([]any, len(vs))
			for i, v := range vs {
				arr[i] = coerce(v, item)
			}
			obj[k] = arr
			return nil
		}
		if len(vs) > 1 {
			return &Violation{"body/" + pointerEscape(k), "repeated"}
		}
		obj[k] = coerce(vs[0], ps)
		return nil
	}
	for k, vs := range values {
		if vi := add(k, vs); vi != nil {
			return vi
		}
	}
	for k, vs := range files {
		if _, dup := obj[k]; dup {
			return &Violation{"body/" + pointerEscape(k), "repeated"}
		}
		if vi := add(k, vs); vi != nil {
			return vi
		}
	}
	return s.validate(obj, "body", 0)
}

// multipartValidate parses a multipart/form-data body (already bounded by the site's body limit)
// and validates its fields and files as one object.
func multipartValidate(s *Schema, contentType string, body []byte) *Violation {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return &Violation{"body", "invalid multipart"}
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	values, files := url.Values{}, map[string][]string{}
	for n := 0; ; n++ {
		part, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return &Violation{"body", "invalid multipart"}
		}
		if n >= maxParts {
			return &Violation{"body", "too many parts"}
		}
		name := part.FormName()
		if name == "" {
			return &Violation{"body", "unnamed part"}
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return &Violation{"body", "invalid multipart"}
		}
		if part.FileName() != "" {
			files[name] = append(files[name], string(data))
		} else {
			values[name] = append(values[name], string(data))
		}
	}
	return formValidate(s, values, files)
}

func pointerEscape(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
	if len(s) > 64 {
		s = s[:64] // names come from the request: keep events short
	}
	return s
}

// coerce turns a path or query string into the JSON value its schema expects (form style).
func coerce(raw string, s *Schema) any {
	switch {
	case s.types["integer"] || s.types["number"]:
		if _, err := strconv.ParseFloat(raw, 64); err == nil {
			return json.Number(raw)
		}
	case s.types["boolean"]:
		if raw == "true" || raw == "false" {
			return raw == "true"
		}
	}
	return raw
}

func (p *param) check(values []string, where string) *Violation {
	if len(values) == 0 {
		if p.required {
			return &Violation{where, "required"}
		}
		return nil
	}
	if p.schema == nil {
		return nil
	}
	if p.schema.types["array"] {
		arr := make([]any, 0, len(values))
		item := p.schema.items
		if item == nil {
			item = &Schema{}
		}
		for _, v := range values {
			for _, part := range strings.Split(v, ",") {
				arr = append(arr, coerce(part, item))
			}
		}
		return p.schema.validate(arr, where, 0)
	}
	if len(values) > 1 {
		return &Violation{where, "repeated"}
	}
	return p.schema.validate(coerce(values[0], p.schema), where, 0)
}

// Validate checks one request without headers or cookies (kept for callers of the Phase 7 API).
func (a *API) Validate(method, path string, query url.Values, contentType string, body []byte) *Violation {
	return a.Check(Request{Method: method, Path: path, Query: query, ContentType: contentType, Body: body})
}

// Request is what Check needs of one HTTP request. Path is relative to the schema's prefix.
type Request struct {
	Method      string
	Path        string
	Query       url.Values
	Header      http.Header // nil: header and cookie parameters are not checked
	ContentType string
	Body        []byte
}

// Check validates one request. A nil result means the request matches the document.
func (a *API) Check(req Request) *Violation {
	method, path, query, contentType, body := req.Method, req.Path, req.Query, req.ContentType, req.Body
	segs := strings.Split(strings.Trim(path, "/"), "/")
	var rt *route
	var vals []string
	for _, r := range a.routes {
		if len(r.segs) != len(segs) {
			continue
		}
		ok := true
		for i, s := range r.segs {
			if s != "" && s != segs[i] {
				ok = false
				break
			}
		}
		if ok {
			rt, vals = r, segs
			break
		}
	}
	if rt == nil {
		return &Violation{"path", "undeclared"}
	}
	if method == "OPTIONS" {
		return nil // CORS preflight carries no data
	}
	op := rt.ops[method]
	if op == nil && method == "HEAD" {
		op = rt.ops["GET"]
	}
	if op == nil {
		return &Violation{"method", "undeclared"}
	}
	for i, n := range rt.names {
		if n == "" {
			continue
		}
		v, err := url.PathUnescape(vals[i])
		if err != nil || v == "" {
			return &Violation{"path " + n, "invalid"}
		}
		if vi := op.path[n].check([]string{v}, "path "+n); vi != nil {
			return vi
		}
	}
	names := make([]string, 0, len(op.query))
	for n := range op.query {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if vi := op.query[n].check(query[n], "query "+pointerEscape(n)); vi != nil {
			return vi
		}
	}
	if req.Header != nil {
		if vi := checkHeaders(op, req.Header); vi != nil {
			return vi
		}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if op.bodyRequired {
			return &Violation{"body", "required"}
		}
		return nil
	}
	mt := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	isJSON := mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
	switch {
	case isJSON && op.jsonBody:
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil || dec.More() {
			return &Violation{"body", "invalid JSON"}
		}
		return op.body.validate(v, "body", 0)
	case mt == "application/x-www-form-urlencoded" && op.form != nil:
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return &Violation{"body", "invalid form"}
		}
		return formValidate(op.form, values, nil)
	case mt == "multipart/form-data" && op.multipart != nil:
		return multipartValidate(op.multipart, contentType, body)
	case op.otherBody && !isJSON:
		return nil // declared media type without a validator: not validated (listed in Warnings)
	case !op.jsonBody && !op.otherBody:
		return &Violation{"body", "undeclared"}
	default:
		return &Violation{"body", "media type"}
	}
}
