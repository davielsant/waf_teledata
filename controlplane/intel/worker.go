package intel

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Worker refreshes feed sources (role waf_intel). A failed fetch changes nothing but the source's
// status: indicators keep their expiry, so a feed outage never removes protection early and never
// touches the data plane, which keeps enforcing its last snapshot.
type Worker struct {
	Pool    *pgxpool.Pool
	Fetcher *Fetcher
	Logger  *slog.Logger
	Now     func() time.Time
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

type dueSource struct {
	ID     int
	Name   string
	Format string
	URL    string
	TTL    int
}

// Step fetches every enabled source that is due and prunes long-expired indicators.
func (w *Worker) Step(ctx context.Context) error {
	now := w.now()
	rows, err := w.Pool.Query(ctx, `SELECT id, name, format, url, ttl_seconds FROM intel_sources
		WHERE enabled AND kind IN ('feed','allow') AND format <> 'manual' AND url IS NOT NULL
		  AND (last_attempt_at IS NULL OR last_attempt_at + make_interval(secs => interval_seconds) <= $1)
		ORDER BY id`, now)
	if err != nil {
		return fmt.Errorf("due sources: %w", err)
	}
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[dueSource])
	if err != nil {
		return fmt.Errorf("due sources: %w", err)
	}
	for _, s := range due {
		w.refresh(ctx, s)
	}
	// Every organization's expired entries too, through the definer function (the worker sees feeds only).
	if _, err := w.Pool.Exec(ctx, `SELECT purge_expired_indicators($1::timestamptz - interval '30 days')`, now); err != nil {
		return fmt.Errorf("prune indicators: %w", err)
	}
	return nil
}

func (w *Worker) refresh(ctx context.Context, s dueSource) {
	start := w.now()
	// Record the attempt first: a restart or a crash never causes a burst of downloads
	// (Spamhaus DROP allows at most one per day).
	if _, err := w.Pool.Exec(ctx, `UPDATE intel_sources SET last_attempt_at = $2 WHERE id = $1`, s.ID, start); err != nil {
		w.Logger.Error("record attempt", "source", s.Name, "err", err)
		return
	}
	fctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	body, err := w.Fetcher.Get(fctx, s.URL)
	var prefixes []netip.Prefix
	if err == nil {
		prefixes, err = ParseFeed(s.Format, body)
	}
	if err != nil {
		w.Logger.Warn("feed refresh failed; indicators kept until they expire", "source", s.Name, "err", err)
		msg := err.Error()
		if len(msg) > 300 {
			msg = msg[:300]
		}
		_, _ = w.Pool.Exec(ctx, `UPDATE intel_sources SET last_error = $2 WHERE id = $1`, s.ID, msg)
		return
	}
	if err := w.store(ctx, s, prefixes, start); err != nil {
		w.Logger.Error("store indicators", "source", s.Name, "err", err)
		_, _ = w.Pool.Exec(ctx, `UPDATE intel_sources SET last_error = $2 WHERE id = $1`, s.ID, "store failed")
		return
	}
	w.Logger.Info("feed refreshed", "source", s.Name, "entries", len(prefixes))
}

// store upserts the feed's prefixes and expires the ones the feed no longer lists.
func (w *Worker) store(ctx context.Context, s dueSource, prefixes []netip.Prefix, now time.Time) error {
	cidrs := make([]string, len(prefixes))
	for i, p := range prefixes {
		cidrs[i] = p.String()
	}
	expires := now.Add(time.Duration(s.TTL) * time.Second)
	return pgx.BeginFunc(ctx, w.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO threat_indicators (source_id, cidr, first_seen, last_seen, expires_at)
			SELECT $1, c::cidr, $2, $2, $3 FROM unnest($4::text[]) AS c
			ON CONFLICT (source_id, cidr, (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid))) DO UPDATE SET last_seen = $2, expires_at = $3`,
			s.ID, now, expires, cidrs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE threat_indicators SET expires_at = $2
			WHERE source_id = $1 AND last_seen < $2 AND expires_at > $2`, s.ID, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE intel_sources SET last_success_at = $2, last_error = NULL, last_count = $3 WHERE id = $1`,
			s.ID, now, len(prefixes))
		return err
	})
}

// Active loads the indicators the snapshot is built from: unexpired, from enabled sources, global
// and every active organization's (node_intel_indicators; each entry keeps its organization).
func Active(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, now time.Time) ([]Indicator, error) {
	rows, err := q.Query(ctx, `SELECT cidr, source, kind, reliability, expires_at, coalesce(org_id::text, '') FROM node_intel_indicators($1)`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Indicator
	for rows.Next() {
		var cidr string
		var in Indicator
		if err := rows.Scan(&cidr, &in.Source, &in.Kind, &in.Reliability, &in.Expires, &in.Org); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("stored prefix %q: %w", cidr, err)
		}
		in.Prefix = p
		out = append(out, in)
	}
	return out, rows.Err()
}
