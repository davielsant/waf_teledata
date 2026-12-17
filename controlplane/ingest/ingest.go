// Package ingest moves completed spool files (NDJSON security events written by the data plane's
// waf_events module) into PostgreSQL (ADR-0005). Delivery is at-least-once: a file is deleted only
// after its events are committed, and duplicates are ignored by the (ts, event_id) primary key.
// The data plane never waits for this: if the database is down, files simply accumulate.
package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Event mirrors dataplane/caddy/wafevents.Event (the spool contract).
type Event struct {
	TS       time.Time `json:"ts"`
	EventID  string    `json:"event_id"`
	Site     string    `json:"site"`
	Host     string    `json:"host"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	URI      string    `json:"uri"`
	Status   int       `json:"status"`
	// StatusSource: waf | proxy | origin (L-023); anything else is stored as unknown.
	StatusSource string `json:"status_source"`
	Action       string `json:"action"`
	Engine       string `json:"engine"`
	Severity     string `json:"severity"`
	Anomaly      int    `json:"anomaly_score"`
	UserAgent    string `json:"user_agent"`
	Rules        []Rule `json:"rules"`
}

// Rule is one matched rule.
type Rule struct {
	ID       int      `json:"id"`
	Msg      string   `json:"msg"`
	Severity string   `json:"severity"`
	Data     string   `json:"data,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// Usage is a per-site, per-minute request count written by the proxy (ADR-0015 metering).
type Usage struct {
	Type     string    `json:"type"`
	RecordID string    `json:"record_id"`
	Site     string    `json:"site"`
	TS       time.Time `json:"ts"`
	Requests int64     `json:"requests"`
	// Inspection load in the same minute (L-018).
	RefusedSite  int64 `json:"refused_site"`
	RefusedOrg   int64 `json:"refused_org"`
	RefusedNode  int64 `json:"refused_node"`
	WaitMillis   int64 `json:"wait_ms"`
	PeakInflight int64 `json:"peak_inflight"`
	InspectLimit int64 `json:"inspect_limit"`
	// Event pipeline in the same minute (L-024).
	EventsDropped int64 `json:"events_dropped"`
	EventsQueued  int64 `json:"events_queued"`
	SpoolPct      int64 `json:"spool_pct"`
}

var recordIDRE = regexp.MustCompile(`^[0-9a-f]{24}$`)

func (u Usage) valid() bool {
	for _, n := range []int64{u.Requests, u.RefusedSite, u.RefusedOrg, u.RefusedNode, u.WaitMillis} {
		if n < 0 || n > 1e10 {
			return false
		}
	}
	return recordIDRE.MatchString(u.RecordID) && u.Site != "" && len(u.Site) <= 64 && !u.TS.IsZero() &&
		u.PeakInflight >= 0 && u.PeakInflight <= 1e6 && u.InspectLimit >= 0 && u.InspectLimit <= 1e6 &&
		u.EventsDropped >= 0 && u.EventsDropped <= 1e10 && u.EventsQueued >= 0 && u.EventsQueued <= 1e7 && u.SpoolPct >= 0 && u.SpoolPct <= 100
}

// ParseFile reads one spool file's security events. Malformed lines are skipped and counted.
func ParseFile(path string) (events []Event, malformed int, err error) {
	events, _, malformed, err = ParseSpool(path)
	return events, malformed, err
}

// ParseSpool reads one spool file: security events and usage records. Malformed lines are skipped
// and counted, never fatal.
func ParseSpool(path string) (events []Event, usage []Usage, malformed int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("open spool file: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var kind struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(sc.Bytes(), &kind) == nil && kind.Type == "usage" {
			var u Usage
			if json.Unmarshal(sc.Bytes(), &u) != nil || !u.valid() {
				malformed++
				continue
			}
			u.Site = sanitize(u.Site)
			usage = append(usage, u)
			continue
		}
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.EventID == "" || e.Site == "" || e.TS.IsZero() ||
			(e.Action != "blocked" && e.Action != "detected") {
			malformed++
			continue
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, 0, fmt.Errorf("read spool file: %w", err)
	}
	return events, usage, malformed, nil
}

// storeUsage adds usage records, one transaction per organization; a record id is stored once, so
// a spool file read twice never counts twice.
func (in *Ingestor) storeUsage(ctx context.Context, usage []Usage) error {
	byOrg := map[string][]Usage{}
	for _, u := range usage {
		r, err := in.resolve(ctx, u.Site)
		if err != nil {
			return err
		}
		byOrg[r.org] = append(byOrg[r.org], u)
	}
	for org, list := range byOrg {
		err := pgx.BeginFunc(ctx, in.Pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", org); err != nil {
				return err
			}
			b := &pgx.Batch{}
			for _, u := range list {
				b.Queue(`INSERT INTO usage_records (record_id, org_id, site_name, ts, requests, refused_site, refused_org, refused_node,
					wait_ms, peak_inflight, inspect_limit, events_dropped, events_queued, spool_pct)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`,
					u.RecordID, org, u.Site, u.TS, u.Requests, u.RefusedSite, u.RefusedOrg, u.RefusedNode, u.WaitMillis, u.PeakInflight, u.InspectLimit,
					u.EventsDropped, u.EventsQueued, u.SpoolPct)
			}
			return tx.SendBatch(ctx, b).Close()
		})
		if err != nil {
			return fmt.Errorf("insert usage for org %s: %w", org, err)
		}
	}
	return nil
}

// Category is the first attack-* tag of the event's rules ("" if none).
func (e Event) Category() string {
	for _, r := range e.Rules {
		for _, t := range r.Tags {
			if strings.HasPrefix(t, "attack-") {
				return strings.TrimPrefix(t, "attack-")
			}
		}
	}
	return ""
}

// Ingestor drains a spool directory into PostgreSQL.
type Ingestor struct {
	Pool       *pgxpool.Pool
	SpoolDir   string
	DefaultOrg string // organization for events of sites not registered yet
	Logger     *slog.Logger
	// RetentionDays drops event partitions older than this, once a day (TD-20; 0 = 90 days).
	RetentionDays int

	mu        sync.Mutex
	sites     map[string]siteRef
	sitesTime time.Time
	partDay   time.Time
}

type siteRef struct{ org, id string }

// Stats of one pass. Quarantined counts events the database refused (data errors); they are written
// to <spool>/quarantine/ for inspection instead of blocking the pipeline.
type Stats struct {
	Files, Events, Usage, Malformed, Quarantined int
}

// sanitize repeats the data plane's cleaning (defence in depth): PostgreSQL rejects NUL in text and
// jsonb, and a single bad event must never stall ingestion.
func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if r == 0 {
			return '�'
		}
		return r
	}, s)
}

func (e *Event) sanitize() {
	for _, p := range []*string{&e.EventID, &e.Site, &e.Host, &e.ClientIP, &e.Method, &e.URI, &e.Action, &e.Engine, &e.Severity, &e.UserAgent} {
		*p = sanitize(*p)
	}
	for i := range e.Rules {
		e.Rules[i].Msg, e.Rules[i].Severity, e.Rules[i].Data = sanitize(e.Rules[i].Msg), sanitize(e.Rules[i].Severity), sanitize(e.Rules[i].Data)
		for j := range e.Rules[i].Tags {
			e.Rules[i].Tags[j] = sanitize(e.Rules[i].Tags[j])
		}
	}
}

// isDataError reports PostgreSQL errors caused by the event content (classes 22 and 23), as opposed to
// connection or server problems, which must keep the file for a retry.
func isDataError(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (strings.HasPrefix(pe.Code, "22") || strings.HasPrefix(pe.Code, "23"))
}

// Step ingests every completed spool file once. A database error stops the pass and keeps the files.
func (in *Ingestor) Step(ctx context.Context) (Stats, error) {
	var st Stats
	if err := in.ensurePartitions(ctx); err != nil {
		return st, err
	}
	files, err := filepath.Glob(filepath.Join(in.SpoolDir, "*.ndjson"))
	if err != nil {
		return st, fmt.Errorf("list spool: %w", err)
	}
	sort.Strings(files)
	for _, f := range files {
		evs, usage, bad, err := ParseSpool(f)
		if err != nil {
			return st, err
		}
		if err := in.storeUsage(ctx, usage); err != nil {
			if !isDataError(err) {
				return st, fmt.Errorf("store usage %s: %w", filepath.Base(f), err)
			}
			in.Logger.Warn("usage records refused by the database, skipped", "file", filepath.Base(f), "err", err)
		}
		st.Usage += len(usage)
		for i := range evs {
			evs[i].sanitize()
		}
		if err := in.store(ctx, evs); err != nil {
			if !isDataError(err) {
				return st, fmt.Errorf("store %s: %w", filepath.Base(f), err)
			}
			// A data error rolled back the batch: store event by event, quarantining the refused ones.
			q, err := in.storeOneByOne(ctx, evs, f)
			if err != nil {
				return st, fmt.Errorf("store %s one by one: %w", filepath.Base(f), err)
			}
			st.Quarantined += q
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return st, fmt.Errorf("remove ingested file: %w", err)
		}
		st.Files++
		st.Events += len(evs)
		st.Malformed += bad
	}
	return st, nil
}

// DefaultRetentionDays is how long security events are kept (doc 05 §4).
const DefaultRetentionDays = 90

func (in *Ingestor) ensurePartitions(ctx context.Context) error {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if in.partDay.Equal(today) {
		return nil
	}
	var created int
	if err := in.Pool.QueryRow(ctx, "SELECT ensure_security_event_partitions($1::date, 8)", today).Scan(&created); err != nil {
		return fmt.Errorf("ensure partitions: %w", err)
	}
	in.partDay = today
	if created > 0 {
		in.Logger.Info("event partitions created", "count", created)
	}
	keep := in.RetentionDays
	if keep == 0 {
		keep = DefaultRetentionDays
	}
	var dropped int
	if err := in.Pool.QueryRow(ctx, "SELECT drop_security_event_partitions($1)", keep).Scan(&dropped); err != nil {
		in.partDay = time.Time{} // try again on the next pass
		return fmt.Errorf("event retention: %w", err)
	}
	if dropped > 0 {
		in.Logger.Info("event partitions dropped (retention)", "count", dropped, "keep_days", keep)
	}
	return nil
}

func (in *Ingestor) resolve(ctx context.Context, name string) (siteRef, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if r, ok := in.sites[name]; ok && time.Since(in.sitesTime) <= time.Minute {
		return r, nil
	}
	// Reload when the list is old, and also on a miss: a site created since the last load must not
	// fall to the default organization (its events would be stored in another tenant). A miss reloads
	// at most once a second, so events of a truly unknown site cannot hammer the database.
	if in.sites == nil || time.Since(in.sitesTime) > time.Second {
		rows, err := in.Pool.Query(ctx, "SELECT name, org_id::text, id::text FROM sites")
		if err != nil {
			return siteRef{}, fmt.Errorf("load sites: %w", err)
		}
		m := map[string]siteRef{}
		for rows.Next() {
			var n string
			var r siteRef
			if err := rows.Scan(&n, &r.org, &r.id); err != nil {
				rows.Close()
				return siteRef{}, fmt.Errorf("scan site: %w", err)
			}
			m[n] = r
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return siteRef{}, fmt.Errorf("load sites: %w", err)
		}
		in.sites, in.sitesTime = m, time.Now()
	}
	if r, ok := in.sites[name]; ok {
		return r, nil
	}
	return siteRef{org: in.DefaultOrg}, nil
}

func (in *Ingestor) storeOneByOne(ctx context.Context, evs []Event, file string) (int, error) {
	var refused []Event
	for _, e := range evs {
		if err := in.store(ctx, []Event{e}); err != nil {
			if !isDataError(err) {
				return 0, err
			}
			in.Logger.Warn("event refused by the database, quarantined", "event_id", e.EventID, "err", err)
			refused = append(refused, e)
		}
	}
	if len(refused) == 0 {
		return 0, nil
	}
	qdir := filepath.Join(in.SpoolDir, "quarantine")
	if err := os.MkdirAll(qdir, 0o750); err != nil {
		return 0, fmt.Errorf("quarantine dir: %w", err)
	}
	var b strings.Builder
	for _, e := range refused {
		line, err := json.Marshal(e)
		if err != nil {
			return 0, err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	q := filepath.Join(qdir, strings.TrimSuffix(filepath.Base(file), ".ndjson")+".refused")
	if err := os.WriteFile(q, []byte(b.String()), 0o640); err != nil {
		return 0, fmt.Errorf("write quarantine: %w", err)
	}
	return len(refused), nil
}

// store inserts the events, one transaction per organization, with app.org_id set for RLS.
func (in *Ingestor) store(ctx context.Context, evs []Event) error {
	byOrg := map[string][]Event{}
	refs := map[string]siteRef{}
	for _, e := range evs {
		r, err := in.resolve(ctx, e.Site)
		if err != nil {
			return err
		}
		refs[e.Site] = r
		byOrg[r.org] = append(byOrg[r.org], e)
	}
	for org, list := range byOrg {
		err := pgx.BeginFunc(ctx, in.Pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", org); err != nil {
				return err
			}
			b := &pgx.Batch{}
			for _, e := range list {
				detail, err := json.Marshal(map[string]any{"rules": e.Rules})
				if err != nil {
					return err
				}
				ids := make([]int32, 0, len(e.Rules))
				for _, r := range e.Rules {
					ids = append(ids, int32(r.ID))
				}
				var ip *netip.Addr
				if a, err := netip.ParseAddr(e.ClientIP); err == nil {
					ip = &a
				}
				var status *int16
				if e.Status > 0 && e.Status < 1000 {
					s := int16(e.Status)
					status = &s
				}
				var source *string
				if s := e.StatusSource; status != nil && (s == "waf" || s == "proxy" || s == "origin") {
					source = &s
				}
				var siteID *string
				if id := refs[e.Site].id; id != "" {
					siteID = &id
				}
				b.Queue(`INSERT INTO security_events (org_id, site_id, site_name, ts, event_id, host, src_ip, method, uri,
					status, action, engine, severity, anomaly_score, rule_ids, category, user_agent, detail, status_source)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
					ON CONFLICT DO NOTHING`,
					org, siteID, e.Site, e.TS, e.EventID, e.Host, ip, e.Method, e.URI, status, e.Action, e.Engine,
					e.Severity, e.Anomaly, ids, e.Category(), e.UserAgent, detail, source)
			}
			return tx.SendBatch(ctx, b).Close()
		})
		if err != nil {
			return fmt.Errorf("insert events for org %s: %w", org, err)
		}
	}
	return nil
}
