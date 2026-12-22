package behavior

import (
	"fmt"
	"time"
)

// Shared behaviour state (Phase 10 stage 4, L-035, ADR-0018). Each proxy writes LocalState
// (local.json in WAF_STATE_DIR); waf-agent sends it to the control plane, which keeps the latest
// report of every node in memory and answers with RemoteState: the other nodes' figures summed per
// limiter and key, written by the agent to remote.json. Limiter IDs name the site, the rule and its
// parameters, so nodes running the same bundle use the same IDs.

// StateFormat versions local.json and remote.json.
const StateFormat = 1

// Bounds of one report and of one answer.
const (
	MaxStateLimiters = 5000
	MaxStateKeys     = 50000  // keys in one node's report
	MaxRemoteKeys    = 100000 // keys in one answer (keeps it under MaxStateBytes)
	MaxStateBytes    = 8 << 20
	// StateFreshFor: a node's report older than this is left out of the answers.
	StateFreshFor = 30 * time.Second
)

// LocalState is one node's report (local.json).
type LocalState struct {
	Format   int                     `json:"format"`
	Time     time.Time               `json:"time"`
	Limiters map[string]LimiterState `json:"limiters"`
}

// LimiterState is one limiter's exported keys: [tokens used and not yet refilled, block deadline
// (Unix seconds, 0 for none)].
type LimiterState struct {
	Capacity float64               `json:"capacity"`
	Rate     float64               `json:"rate"`
	Keys     map[string][2]float64 `json:"keys"`
}

// RemoteState is the answer for one node (remote.json): per limiter and key, [tokens used by the
// other nodes, latest block deadline, as of (Unix seconds)].
type RemoteState struct {
	Format   int                              `json:"format"`
	Limiters map[string]map[string][3]float64 `json:"limiters"`
}

// Validate checks a node's report against the bounds.
func (s *LocalState) Validate() error {
	if s.Format != StateFormat {
		return fmt.Errorf("state format %d, want %d", s.Format, StateFormat)
	}
	if len(s.Limiters) > MaxStateLimiters {
		return fmt.Errorf("more than %d limiters", MaxStateLimiters)
	}
	n := 0
	for id, l := range s.Limiters {
		if id == "" || len(id) > 512 || !(l.Capacity > 0) || !(l.Rate > 0) || l.Capacity > 1e7 || l.Rate > 1e7 {
			return fmt.Errorf("invalid limiter %q", id)
		}
		for k, v := range l.Keys {
			if k == "" || len(k) > 256 || v[0] < 0 || v[0] > l.Capacity || v[1] < 0 {
				return fmt.Errorf("invalid key in limiter %q", id)
			}
		}
		if n += len(l.Keys); n > MaxStateKeys {
			return fmt.Errorf("more than %d keys", MaxStateKeys)
		}
	}
	return nil
}

// Report is a node's last LocalState with the time the control plane received it.
type Report struct {
	State    LocalState
	Received time.Time
}

// Merge builds the answer for node self from the reports of the other nodes: used tokens are
// decayed at each limiter's rate from the time a report was received to now and summed; the
// latest block deadline wins. Stale reports and spent entries are left out.
func Merge(reports map[string]Report, self string, now time.Time) RemoteState {
	out := RemoteState{Format: StateFormat, Limiters: map[string]map[string][3]float64{}}
	at := float64(now.Unix())
	total := 0
	for node, r := range reports {
		age := now.Sub(r.Received)
		if node == self || age > StateFreshFor || age < 0 {
			continue
		}
		for id, l := range r.State.Limiters {
			m := out.Limiters[id]
			for k, v := range l.Keys {
				used := max(0, v[0]-age.Seconds()*l.Rate)
				blocked := v[1]
				if blocked <= at {
					blocked = 0
				}
				if used < 0.5 && blocked == 0 {
					continue
				}
				if m == nil {
					m = map[string][3]float64{}
					out.Limiters[id] = m
				}
				cur, ok := m[k]
				if !ok {
					if total >= MaxRemoteKeys {
						continue
					}
					total++
				}
				m[k] = [3]float64{cur[0] + used, max(cur[1], blocked), at}
			}
		}
	}
	return out
}
