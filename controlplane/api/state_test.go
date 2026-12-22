package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

func TestNodeStateExchange(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	s := &Server{Now: func() time.Time { return now }}
	post := func(node, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleNodeState(w, httptest.NewRequest(http.MethodPost, "/api/node/state", strings.NewReader(body)), node)
		return w
	}
	report := func(used float64) string {
		b, _ := json.Marshal(behavior.LocalState{Format: behavior.StateFormat, Time: now, Limiters: map[string]behavior.LimiterState{
			"rl|shop|api|ip|10|60": {Capacity: 10, Rate: 1, Keys: map[string][2]float64{"198.51.100.1": {used, 0}}}}})
		return string(b)
	}
	if w := post("node-a", report(4)); w.Code != 200 || strings.Contains(w.Body.String(), "198.51.100.1") {
		t.Fatalf("first node: %d %s", w.Code, w.Body)
	}
	w := post("node-b", report(3))
	var rs behavior.RemoteState
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rs) != nil {
		t.Fatalf("second node: %d %s", w.Code, w.Body)
	}
	if got := rs.Limiters["rl|shop|api|ip|10|60"]["198.51.100.1"]; got[0] != 4 {
		t.Errorf("node-b sees %v, want node-a's 4 tokens", got)
	}
	// Reports older than StateFreshFor are no longer used.
	now = now.Add(behavior.StateFreshFor + time.Second)
	if w := post("node-b", report(3)); strings.Contains(w.Body.String(), "198.51.100.1") {
		t.Errorf("stale report used: %s", w.Body)
	}
	for _, bad := range []string{"{", `{"format":9}`, `{"format":1,"limiters":{"x":{"capacity":1,"rate":1,"keys":{"k":[5,0]}}}}`} {
		if w := post("node-a", bad); w.Code != 400 {
			t.Errorf("report %s: %d, want 400", bad, w.Code)
		}
	}
}

func TestNodeStateNeedsNodeToken(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/node/state", strings.NewReader(`{"format":1}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("without a node token: %d", w.Code)
	}
}
