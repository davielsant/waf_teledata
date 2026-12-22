package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Event upload (Phase 10 stage 6, ADR-0020 §5, L-020/L-051): a node in pull mode sends its proxy's
// completed spool files (security events and usage records) to the control plane, which writes them
// into the ingestor's spool. The node then deletes them. Storage is idempotent (event IDs), so a
// file sent twice after a crash is stored once. The management host then needs no data plane.

// MaxEventUpload bounds one uploaded spool file (the proxy completes files at 16 MiB).
const MaxEventUpload = 24 << 20

// eventsPerRound bounds the files sent in one call, so a backlog drains over several rounds.
const eventsPerRound = 20

// UploadEvents sends up to eventsPerRound completed spool files, oldest first, and returns how many
// were accepted. It does nothing without a control plane, a spool directory, or in state-only mode
// (there the control plane's ingestor reads the spool itself).
func (a *Agent) UploadEvents(ctx context.Context) (int, error) {
	if a.Puller == nil || a.Puller.StateOnly || a.SpoolDir == "" {
		return 0, nil
	}
	files, err := filepath.Glob(filepath.Join(a.SpoolDir, "*.ndjson"))
	if err != nil {
		return 0, err
	}
	sort.Strings(files) // names start with the creation time
	sent := 0
	for _, f := range files[:min(len(files), eventsPerRound)] {
		raw, err := os.ReadFile(f)
		if err != nil {
			return sent, fmt.Errorf("read %s: %w", filepath.Base(f), err)
		}
		if len(raw) > MaxEventUpload {
			// Cannot be sent; kept aside for the operator rather than blocking every later file.
			if err := os.Rename(f, strings.TrimSuffix(f, ".ndjson")+".oversize"); err != nil {
				return sent, err
			}
			a.Logger.Error("spool file larger than the upload bound; kept as .oversize", "file", filepath.Base(f), "bytes", len(raw))
			continue
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(raw); err != nil {
			return sent, err
		}
		if err := zw.Close(); err != nil {
			return sent, err
		}
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		resp, err := a.Puller.doWith(cctx, http.MethodPost, "/api/node/events?name="+url.QueryEscape(filepath.Base(f)), &buf,
			map[string]string{"Content-Type": "application/x-ndjson", "Content-Encoding": "gzip"})
		if err != nil {
			cancel()
			return sent, fmt.Errorf("upload %s: %w", filepath.Base(f), err)
		}
		resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			return sent, fmt.Errorf("upload %s: status %d", filepath.Base(f), resp.StatusCode)
		}
		if err := os.Remove(f); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}
