package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/token"

	"github.com/davielsant/waf_teledata/dataplane/apischema"
)

// OpenAPI document check and YAML conversion (Phase 10, L-043). The proxy only reads JSON documents;
// the dashboard sends YAML or JSON here before adding a document to a site's api_security policy,
// and shows what the validator will not enforce (Warnings) before anything is published.

// maxOpenAPIDoc bounds the submitted document and the JSON it becomes (the proxy's limit per document).
const maxOpenAPIDoc = 512 << 10

// toJSONDocument returns the document as JSON. YAML anchors and aliases are refused: an alias can
// expand a small document into a huge one (billion laughs), and OpenAPI documents do not need them.
func toJSONDocument(doc string) ([]byte, error) {
	if len(doc) > maxOpenAPIDoc {
		return nil, fmt.Errorf("document larger than %d bytes", maxOpenAPIDoc)
	}
	trimmed := strings.TrimSpace(doc)
	if strings.HasPrefix(trimmed, "{") {
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		return []byte(trimmed), nil
	}
	for _, tk := range lexer.Tokenize(doc) {
		if tk.Type == token.AnchorType || tk.Type == token.AliasType {
			return nil, fmt.Errorf("YAML anchors and aliases are not accepted (line %d)", tk.Position.Line)
		}
	}
	var v any
	if err := yaml.UnmarshalWithOptions([]byte(doc), &v, yaml.UseOrderedMap(), yaml.Strict()); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	out, err := yaml.YAMLToJSON([]byte(doc))
	if err != nil {
		return nil, fmt.Errorf("YAML to JSON: %w", err)
	}
	if len(out) > maxOpenAPIDoc {
		return nil, fmt.Errorf("document larger than %d bytes as JSON", maxOpenAPIDoc)
	}
	return bytes.TrimSpace(out), nil
}

// handleOpenAPICheck converts and compiles a document without storing anything: the response is
// the JSON document and the list of what the proxy will not enforce.
func (s *Server) handleOpenAPICheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Document string `json:"document"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	doc, err := toJSONDocument(req.Document)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	a, err := apischema.Compile(doc)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	warnings := a.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"spec": json.RawMessage(doc), "warnings": warnings})
}
