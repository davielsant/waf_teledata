package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/intel"
)

// Intel bundles (ADR-0011) travel on their own channel so feed updates never reload Caddy:
//
//	intel/inbox/<version>/   signed bundles holding only snapshot.json
//	intel/rejected/          bundles that failed verification or validation
//	intel/snapshot.json      the verified snapshot the proxy's waf_intel module reads
//	intel/state.json         current version and history
//
// A bad bundle never replaces the current snapshot, so enforcement continues on the last good one.

// IntelState is persisted in intel/state.json.
type IntelState struct {
	Current string  `json:"current"`
	Entries int     `json:"entries"`
	History []Event `json:"history"`
}

// LoadIntelState reads intel/state.json (an absent file is an empty state).
func (a *Agent) LoadIntelState() (IntelState, error) {
	var st IntelState
	b, err := os.ReadFile(a.path("intel", "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read intel state: %w", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("parse intel state: %w", err)
	}
	return st, nil
}

func (a *Agent) saveIntelState(st IntelState) error {
	if len(st.History) > 200 {
		st.History = st.History[len(st.History)-200:]
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal intel state: %w", err)
	}
	return writeAtomic(a.path("intel", "state.json"), b)
}

func writeAtomic(file string, b []byte) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// stepIntel applies pending intel bundles in version order.
func (a *Agent) stepIntel() error {
	for _, d := range []string{"intel/inbox", "intel/rejected"} {
		if err := os.MkdirAll(a.path(d), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	entries, err := os.ReadDir(a.path("intel", "inbox"))
	if err != nil {
		return fmt.Errorf("read intel inbox: %w", err)
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() {
			versions = append(versions, e.Name())
		}
	}
	if len(versions) == 0 {
		return nil
	}
	slices.Sort(versions)
	st, err := a.LoadIntelState()
	if err != nil {
		return err
	}
	for _, v := range versions {
		n, err := a.acceptIntel(st.Current, v)
		ev := Event{Time: time.Now().UTC(), Version: v, Action: "applied"}
		if err != nil {
			a.Logger.Error("intel bundle rejected", "version", v, "err", err)
			ev.Action, ev.Reason = "rejected", err.Error()
			dst := a.path("intel", "rejected", fmt.Sprintf("%s-%d", v, time.Now().Unix()))
			if os.Rename(a.path("intel", "inbox", v), dst) != nil {
				_ = os.RemoveAll(a.path("intel", "inbox", v))
			}
		} else {
			st.Current, st.Entries = v, n
			a.Logger.Info("intel snapshot applied", "version", v, "entries", n)
			_ = os.RemoveAll(a.path("intel", "inbox", v))
		}
		st.History = append(st.History, ev)
	}
	return a.saveIntelState(st)
}

func (a *Agent) acceptIntel(current, v string) (int, error) {
	if !bundle.ValidVersion(v) {
		return 0, fmt.Errorf("invalid version directory %q", v)
	}
	if current != "" && v <= current {
		return 0, fmt.Errorf("version %s is not newer than current %s (downgrades are refused)", v, current)
	}
	dir := a.path("intel", "inbox", v)
	m, err := bundle.Verify(dir, a.PublicKey)
	if err != nil {
		return 0, err
	}
	if m.Version != v || m.Entry != intel.SnapshotFile || len(m.Files) != 1 || len(m.Probes) != 0 {
		return 0, fmt.Errorf("not an intel bundle (version %s, entry %q, %d files)", m.Version, m.Entry, len(m.Files))
	}
	raw, err := os.ReadFile(a.path("intel", "inbox", v, intel.SnapshotFile))
	if err != nil {
		return 0, err
	}
	t, err := intel.Parse(raw)
	if err != nil {
		return 0, err
	}
	if t.Version != v {
		return 0, fmt.Errorf("snapshot version %s does not match bundle %s", t.Version, v)
	}
	if err := writeAtomic(a.path("intel", intel.SnapshotFile), raw); err != nil {
		return 0, fmt.Errorf("install snapshot: %w", err)
	}
	return t.Entries, nil
}
