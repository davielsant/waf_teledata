package wafevents

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// The effective status and its source reach the event (L-023): a WAF refusal, a proxy failure and
// an origin response are told apart, and no status is invented.
func TestEffectiveStatus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	sp, err := SpoolerFor(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { StopSpoolersUnder(filepath.Dir(dir)) })
	cases := []struct {
		name, action string
		next         func(w http.ResponseWriter) error
		status       int
		source       string
	}{
		{"waf refusal", "blocked", func(http.ResponseWriter) error {
			return caddyhttp.HandlerError{StatusCode: 403, Err: errors.New("interruption")}
		}, 403, SourceWAF},
		{"origin response in detection mode", "detected", func(w http.ResponseWriter) error {
			w.WriteHeader(201)
			_, _ = w.Write([]byte("ok"))
			return nil
		}, 201, SourceOrigin},
		{"proxy failure", "detected", func(http.ResponseWriter) error {
			return caddyhttp.HandlerError{StatusCode: 502, Err: errors.New("dial origin")}
		}, 502, SourceProxy},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set(TxHeader, "client-chosen-id") // must be replaced
		w := httptest.NewRecorder()
		var seenID string
		_ = TxStatus{}.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			seenID = r.Header.Get(TxHeader)
			// What Coraza's audit writer does during the request: the event is held, not spooled.
			if !hold(Event{EventID: seenID, Site: "shop", Action: c.action, Rules: []Rule{{ID: 942100}}}, sp) {
				t.Errorf("%s: event not held", c.name)
			}
			return c.next(w)
		}))
		if seenID == "client-chosen-id" || len(seenID) != 24 || w.Header().Get("X-Request-Id") != seenID {
			t.Fatalf("%s: request ID %q (response header %q)", c.name, seenID, w.Header().Get("X-Request-Id"))
		}
		time.Sleep(RotateAge + 500*time.Millisecond)
		found := false
		for _, ev := range readEvents(t, dir) {
			if ev.EventID == seenID {
				found = true
				if ev.Status != c.status || ev.StatusSource != c.source {
					t.Errorf("%s: status %d source %q, want %d %q", c.name, ev.Status, ev.StatusSource, c.status, c.source)
				}
			}
		}
		if !found {
			t.Errorf("%s: event not spooled after the request", c.name)
		}
	}
	// Without waf_events_tx (no pending request) an event is not held.
	if hold(Event{EventID: "nobody-waits"}, sp) {
		t.Error("event held with no request waiting for it")
	}
}
