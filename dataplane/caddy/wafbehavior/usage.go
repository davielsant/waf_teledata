package wafbehavior

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/caddy/wafevents"
)

// Usage metering (Phase 9, ADR-0015): waf_ratelimit, present on every site that inspects traffic,
// counts requests per site in memory; once a minute one usage record per site is written to the
// spool, and the ingestor stores it. Nothing on the request path does more than an atomic add.

// UsageRecord is the spool line of one site and minute ("type":"usage" tells it from events).
type UsageRecord struct {
	Type     string    `json:"type"`
	RecordID string    `json:"record_id"`
	Site     string    `json:"site"`
	TS       time.Time `json:"ts"` // start of the minute counted
	Requests int64     `json:"requests"`
}

type usageEntry struct {
	site  string
	spool *wafevents.Spooler
	n     atomic.Int64
}

var (
	usageMu    sync.Mutex
	usageSites = map[string]*usageEntry{} // site + spool directory; survives configuration reloads
	usageOnce  sync.Once
)

func usageFor(site, spoolDir string, sp *wafevents.Spooler) *usageEntry {
	usageMu.Lock()
	defer usageMu.Unlock()
	k := site + "\x00" + spoolDir
	if e, ok := usageSites[k]; ok {
		return e
	}
	e := &usageEntry{site: site, spool: sp}
	usageSites[k] = e
	usageOnce.Do(func() { go usageLoop() })
	return e
}

func usageLoop() {
	for {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		time.Sleep(next.Sub(now))
		flushUsage(next.Add(-time.Minute))
	}
}

// flushUsage writes the counts accumulated so far as the minute starting at minute.
func flushUsage(minute time.Time) {
	usageMu.Lock()
	entries := make([]*usageEntry, 0, len(usageSites))
	for _, e := range usageSites {
		entries = append(entries, e)
	}
	usageMu.Unlock()
	for _, e := range entries {
		n := e.n.Swap(0)
		if n == 0 {
			continue
		}
		var id [12]byte
		_, _ = rand.Read(id[:])
		b, err := json.Marshal(UsageRecord{Type: "usage", RecordID: hex.EncodeToString(id[:]), Site: e.site, TS: minute.UTC(), Requests: n})
		if err != nil {
			continue
		}
		e.spool.Enqueue(append(b, '\n'))
	}
}
