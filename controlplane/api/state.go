package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Shared behaviour state between data-plane nodes (Phase 10 stage 4, L-035, ADR-0018). Each node's
// agent posts its proxy's limiter state every few seconds and gets back the other nodes' figures.
// Reports are kept in memory only: they are short-lived counters, every report is complete, and
// after an API restart the next round of reports rebuilds the picture. Nothing here is on a node's
// request path: a failed exchange only means the node enforces with its own counters.

type nodeStates struct {
	mu      sync.Mutex
	reports map[string]behavior.Report
}

// put stores a node's report and drops reports too old to be used.
func (n *nodeStates) put(node string, st behavior.LocalState, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.reports == nil {
		n.reports = map[string]behavior.Report{}
	}
	for id, r := range n.reports {
		if now.Sub(r.Received) > behavior.StateFreshFor {
			delete(n.reports, id)
		}
	}
	n.reports[node] = behavior.Report{State: st, Received: now}
}

// answer merges the other nodes' reports for node.
func (n *nodeStates) answer(node string, now time.Time) behavior.RemoteState {
	n.mu.Lock()
	defer n.mu.Unlock()
	return behavior.Merge(n.reports, node, now)
}

// handleNodeState answers POST /api/node/state (node token).
func (s *Server) handleNodeState(w http.ResponseWriter, r *http.Request, id string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "state report too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "unreadable body")
		return
	}
	var st behavior.LocalState
	if err := json.Unmarshal(raw, &st); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := st.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid state report: "+err.Error())
		return
	}
	now := s.now()
	s.states.put(id, st, now)
	writeJSON(w, http.StatusOK, s.states.answer(id, now))
}
