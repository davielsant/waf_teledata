package api

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davielsant/waf_teledata/dataplane/agent"
)

// A node's uploaded spool file lands, whole, in the ingestor's spool under a name the ingestor reads
// (ADR-0020). Names, lines and sizes are checked first.
func TestNodeEventsUpload(t *testing.T) {
	dir := t.TempDir()
	s := &Server{SpoolDir: dir}
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(b)
		zw.Close()
		return buf.Bytes()
	}
	post := func(name string, body []byte, gzipped bool) int {
		r := httptest.NewRequest(http.MethodPost, "/api/node/events?name="+name, bytes.NewReader(body))
		if gzipped {
			r.Header.Set("Content-Encoding", "gzip")
		}
		w := httptest.NewRecorder()
		s.handleNodeEvents(w, r, "11111111-2222-3333-4444-555555555555")
		return w.Code
	}
	good := []byte(`{"event_id":"a","site":"shop"}` + "\n" + `{"kind":"usage","site":"shop"}` + "\n")
	if st := post("events-1797900000000000000-7.ndjson", gz(good), true); st != 200 {
		t.Fatalf("upload: %d", st)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	if len(files) != 1 || !strings.HasPrefix(filepath.Base(files[0]), "node-11111111-2222-3333-4444-555555555555-events-") {
		t.Fatalf("spool: %v", files)
	}
	if b, _ := os.ReadFile(files[0]); !bytes.Equal(b, good) {
		t.Fatalf("stored %q", b)
	}
	for name, body := range map[string][]byte{
		"../../etc/passwd":       good,
		"events-1-1.ndjson.part": good,
		"events-2-1.ndjson":      []byte("not json\n"),
		"events-3-1.ndjson":      []byte(`["an array"]` + "\n"),
	} {
		if st := post(name, gz(body), true); st != 400 {
			t.Errorf("%s accepted: %d", name, st)
		}
	}
	// The decompressed size is bounded (a small gzip body cannot expand without limit).
	bomb := gz(bytes.Repeat([]byte(" "), agent.MaxEventUpload+10))
	if st := post("events-4-1.ndjson", bomb, true); st != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized after decompression: %d", st)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 1 {
		t.Errorf("refused uploads left files: %v", files)
	}
	if st := (&Server{}).handleNodeEventsCode(); st != http.StatusServiceUnavailable {
		t.Errorf("without a spool: %d", st)
	}
}

func (s *Server) handleNodeEventsCode() int {
	w := httptest.NewRecorder()
	s.handleNodeEvents(w, httptest.NewRequest(http.MethodPost, "/api/node/events?name=events-1-1.ndjson", nil), "n")
	return w.Code
}
