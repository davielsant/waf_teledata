package wafbehavior

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Shared behaviour state (Phase 10 stage 4, L-035, ADR-0018). With WAF_STATE_DIR set, the proxy
// keeps its limiter state in two files of that directory, both handled off the request path:
//
//	local.json   written every StateInterval: per shared limiter and key, the tokens this node
//	             consumed (still unrefilled) and its block deadline. Read back at start, so a
//	             restart keeps counters and running locks.
//	remote.json  written by waf-agent from the control plane's answer: the same figures summed over
//	             the other nodes. Limiters subtract them from their own tokens and honour their
//	             blocks, so N nodes enforce one limit instead of N.
//
// The proxy never calls another service: if the agent or the control plane is down, remote.json
// stops changing, its figures decay at each limiter's refill rate, and enforcement is local again.

// Bounds of what one node exports (the file formats are in dataplane/behavior/state.go).
const (
	maxExportPerLimiter = 2000
	maxExportTotal      = behavior.MaxStateKeys
	restoreMaxAge       = 15 * time.Minute
	remoteMaxAge        = 10 * time.Minute
)

// StateInterval is how often local.json is written and remote.json checked.
var StateInterval = 2 * time.Second

type remoteEntry struct {
	Used         float64
	BlockedUntil time.Time
	At           time.Time
}

type stateStore struct {
	once      sync.Once
	dir       string
	restored  map[string]behavior.LimiterState
	at        time.Time
	remoteMod time.Time
}

var state = &stateStore{dir: os.Getenv("WAF_STATE_DIR")}

// start reads the saved state and starts the writer and reader, once per process.
func (s *stateStore) start() {
	s.once.Do(func() {
		if s.dir == "" {
			return
		}
		s.load()
		go func() {
			t := time.NewTicker(StateInterval)
			defer t.Stop()
			for range t.C {
				now := time.Now()
				if err := s.save(now); err != nil {
					slog.Warn("waf behaviour state: write failed", "err", err)
				}
				s.loadRemote(now)
			}
		}()
	})
}

// load reads the state saved by the previous process, if any.
func (s *stateStore) load() {
	raw, err := os.ReadFile(filepath.Join(s.dir, "local.json"))
	if err != nil {
		return
	}
	var ls behavior.LocalState
	if json.Unmarshal(raw, &ls) == nil && ls.Format == behavior.StateFormat {
		s.restored, s.at = ls.Limiters, ls.Time
	}
}

// restore gives a new limiter the counters and blocks saved before a restart (called with
// limitersMu held, before the limiter is used).
func (s *stateStore) restore(l *limiter, now time.Time) {
	s.start()
	saved, ok := s.restored[l.id]
	if !ok || now.Sub(s.at) > restoreMaxAge || saved.Capacity != l.capacity || saved.Rate != l.rate {
		return
	}
	elapsed := now.Sub(s.at).Seconds()
	for key, v := range saved.Keys {
		used := v[0] - elapsed*l.rate
		until := time.Unix(int64(v[1]), 0)
		if used <= 0 && !now.Before(until) {
			continue
		}
		sh := l.shard(key)
		if len(sh.m) >= l.maxPerShard {
			continue
		}
		b := &bucket{tokens: l.capacity - max(0, used), last: now}
		if v[1] > 0 && now.Before(until) {
			b.blockedUntil = until
		}
		sh.m[key] = b
	}
}

// snapshot returns the state of every shared limiter at now.
func snapshot(now time.Time) behavior.LocalState {
	limitersMu.Lock()
	ls := make([]*limiter, 0, len(limiters))
	for _, l := range limiters {
		if l.shared {
			ls = append(ls, l)
		}
	}
	limitersMu.Unlock()
	out := behavior.LocalState{Format: behavior.StateFormat, Time: now.UTC(), Limiters: map[string]behavior.LimiterState{}}
	total := 0
	for _, l := range ls {
		type kv struct {
			key string
			v   [2]float64
		}
		var keys []kv
		for i := range l.shards {
			sh := &l.shards[i]
			sh.mu.Lock()
			for k, b := range sh.m {
				tokens := min(l.capacity, b.tokens+max(0, now.Sub(b.last).Seconds())*l.rate)
				used := l.capacity - tokens
				var until float64
				if now.Before(b.blockedUntil) {
					until = float64(b.blockedUntil.Unix() + 1)
				}
				if used >= 0.5 || until > 0 {
					keys = append(keys, kv{k, [2]float64{round2(used), until}})
				}
			}
			sh.mu.Unlock()
		}
		if len(keys) == 0 {
			continue
		}
		// Blocks first, then the largest consumers, within the bounds.
		sort.Slice(keys, func(i, j int) bool {
			if (keys[i].v[1] > 0) != (keys[j].v[1] > 0) {
				return keys[i].v[1] > 0
			}
			return keys[i].v[0] > keys[j].v[0]
		})
		n := min(len(keys), maxExportPerLimiter, maxExportTotal-total)
		if n <= 0 {
			break
		}
		st := behavior.LimiterState{Capacity: l.capacity, Rate: l.rate, Keys: make(map[string][2]float64, n)}
		for _, e := range keys[:n] {
			st.Keys[e.key] = e.v
		}
		out.Limiters[l.id] = st
		total += n
	}
	return out
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func (s *stateStore) save(now time.Time) error {
	raw, err := json.Marshal(snapshot(now))
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "local.json"), raw)
}

func writeFileAtomic(file string, b []byte) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// loadRemote installs remote.json when it changed; a missing or invalid file leaves the view as it
// is (its figures decay on their own).
func (s *stateStore) loadRemote(now time.Time) {
	file := filepath.Join(s.dir, "remote.json")
	fi, err := os.Stat(file)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("waf behaviour state: remote state unreadable", "err", err)
		}
		return
	}
	if fi.ModTime().Equal(s.remoteMod) {
		return
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return
	}
	view, err := parseRemote(raw, now)
	if err != nil {
		slog.Warn("waf behaviour state: remote state refused", "err", err)
		return
	}
	s.remoteMod = fi.ModTime()
	remoteView.Store(&view)
}

func parseRemote(raw []byte, now time.Time) (map[string]map[string]remoteEntry, error) {
	var rs behavior.RemoteState
	if err := json.Unmarshal(raw, &rs); err != nil {
		return nil, err
	}
	if rs.Format != behavior.StateFormat {
		return nil, errors.New("unknown format")
	}
	view := make(map[string]map[string]remoteEntry, len(rs.Limiters))
	for id, keys := range rs.Limiters {
		m := make(map[string]remoteEntry, len(keys))
		for k, v := range keys {
			at := time.Unix(int64(v[2]), 0)
			if at.After(now) {
				at = now // another clock ahead of ours
			}
			if now.Sub(at) > remoteMaxAge || v[0] < 0 {
				continue
			}
			m[k] = remoteEntry{Used: v[0], BlockedUntil: time.Unix(int64(v[1]), 0), At: at}
		}
		if len(m) > 0 {
			view[id] = m
		}
	}
	return view, nil
}
