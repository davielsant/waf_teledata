package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/davielsant/waf_teledata/dataplane/agent"
)

// Event upload from pull-mode nodes (Phase 10 stage 6, ADR-0020 §5). A node's agent posts one
// completed spool file at a time; it is written, whole and atomically, into the ingestor's spool,
// which stores events and usage records idempotently (a retried upload duplicates nothing).

// spoolNameRE is the name the proxy gives a completed spool file (wafevents: events-<ns>-<pid>).
var spoolNameRE = regexp.MustCompile(`^events-[0-9]{1,20}-[0-9]{1,10}\.ndjson$`)

func (s *Server) handleNodeEvents(w http.ResponseWriter, r *http.Request, node string) {
	if s.SpoolDir == "" {
		writeErr(w, http.StatusServiceUnavailable, "event upload is not configured (SPOOL_DIR)")
		return
	}
	name := r.URL.Query().Get("name")
	if !spoolNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "invalid spool file name")
		return
	}
	var rd io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "malformed gzip body")
			return
		}
		defer zr.Close()
		rd = zr
	}
	raw, err := io.ReadAll(io.LimitReader(rd, agent.MaxEventUpload+1)) // bounds the decompressed size too
	if err != nil {
		writeErr(w, http.StatusBadRequest, "unreadable body")
		return
	}
	if len(raw) > agent.MaxEventUpload {
		writeErr(w, http.StatusRequestEntityTooLarge, "spool file too large")
		return
	}
	lines := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if line[0] != '{' || !json.Valid(line) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("line %d is not a JSON object", lines+1))
			return
		}
		lines++
	}
	// The ingestor reads only *.ndjson: write under another name, then rename.
	dst := filepath.Join(s.SpoolDir, "node-"+node+"-"+name)
	tmp := dst + ".part"
	if err := os.WriteFile(tmp, raw, 0o640); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"lines": lines})
}
