package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Shared behaviour state (Phase 10 stage 4, L-035, ADR-0018): the proxy writes its limiter state to
// <StateDir>/local.json; SyncState sends it to the control plane and writes the other nodes'
// figures to <StateDir>/remote.json, which the proxy reads. Only the agent talks to the network,
// never on the proxy's request path (ADR-0001); a failed exchange leaves remote.json as it was and
// its figures decay in the proxy.

// SyncState performs one exchange. It does nothing without a control plane or a state directory.
func (a *Agent) SyncState(ctx context.Context) error {
	if a.Puller == nil || a.StateDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(a.StateDir, "local.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil // the proxy has not written its state yet
	}
	if err != nil {
		return fmt.Errorf("read local state: %w", err)
	}
	if len(raw) > behavior.MaxStateBytes {
		return fmt.Errorf("local state larger than %d bytes", behavior.MaxStateBytes)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := a.Puller.do(ctx, http.MethodPost, "/api/node/state", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("send state: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("send state: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, behavior.MaxStateBytes+1))
	if err != nil {
		return fmt.Errorf("read remote state: %w", err)
	}
	if len(body) > behavior.MaxStateBytes {
		return fmt.Errorf("remote state larger than %d bytes", behavior.MaxStateBytes)
	}
	var rs behavior.RemoteState
	if err := json.Unmarshal(body, &rs); err != nil || rs.Format != behavior.StateFormat {
		return fmt.Errorf("remote state: unexpected answer")
	}
	return writeAtomic(filepath.Join(a.StateDir, "remote.json"), body)
}
