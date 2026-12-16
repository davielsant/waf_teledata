package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/intel"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
	dp "github.com/davielsant/waf_teledata/dataplane/intel"
)

// ---- snapshot publication (ADR-0011) ----

// intelLock serializes snapshot builds across API instances.
const intelLock = 7_420_004

// IntelResult describes one publication attempt.
type IntelResult struct {
	Version string `json:"version"`
	Changed bool   `json:"changed"`
	Entries int    `json:"entries"`
	Blocks  int    `json:"blocks"`
}

// PublishIntel builds the snapshot from the active indicators and, when it differs from the last
// one (or force is set), signs it as an intel bundle into intel/inbox for the agent.
func (s *Server) PublishIntel(ctx context.Context, force bool) (IntelResult, error) {
	var res IntelResult
	if s.SigningKey == nil {
		return res, errf(http.StatusServiceUnavailable, "publishing is not configured (no signing key)")
	}
	s.intelMu.Lock()
	defer s.intelMu.Unlock()
	exact := s.now().UTC()
	now := exact.Truncate(time.Second) // version and generation time
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, intelLock); err != nil {
			return err
		}
		inds, err := intel.Active(ctx, tx, exact)
		if err != nil {
			return err
		}
		entries := intel.Build(inds, exact)
		content, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		sha := hex.EncodeToString(sum[:])
		var lastVersion, lastSHA string
		err = tx.QueryRow(ctx, `SELECT version, content_sha256 FROM intel_snapshots ORDER BY version DESC LIMIT 1`).Scan(&lastVersion, &lastSHA)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		res.Entries = len(entries)
		for _, e := range entries {
			if e.Action == dp.Block {
				res.Blocks++
			}
		}
		if sha == lastSHA && !force {
			res.Version = lastVersion
			return nil
		}
		// Versions only grow (the agent refuses downgrades), even if this clock is behind the last one.
		base := now
		if len(lastVersion) >= 16 {
			if lt, err := time.Parse("20060102T150405Z", lastVersion[:16]); err == nil && !lt.Before(now) {
				base = lt.Add(time.Second)
			}
		}
		version := bundle.NewVersion(base, 0)
		raw, err := json.Marshal(dp.Snapshot{Format: dp.Format, Version: version, Generated: now, Entries: entries})
		if err != nil {
			return err
		}
		if _, err := dp.Parse(raw); err != nil { // the data plane must accept what we sign
			return fmt.Errorf("built snapshot invalid: %w", err)
		}
		var scores, allows int
		for _, e := range entries {
			switch e.Action {
			case dp.Score:
				scores++
			case dp.Allow:
				allows++
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO intel_snapshots (version, created_at, content_sha256, entries, blocks, scores, allows)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, version, now, sha, len(entries), res.Blocks, scores, allows); err != nil {
			return err
		}
		inbox, staging := filepath.Join(s.BundlesDir, "intel", "inbox"), filepath.Join(s.BundlesDir, "intel", "staging")
		for _, d := range []string{inbox, staging} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return err
			}
		}
		m := bundle.Manifest{Version: version, Created: now, Entry: dp.SnapshotFile}
		if err := bundle.Write(filepath.Join(staging, version), m, map[string][]byte{dp.SnapshotFile: raw}, s.SigningKey); err != nil {
			return fmt.Errorf("write intel bundle: %w", err)
		}
		// Archived for nodes that pull (ADR-0015), then handed to the local agent atomically.
		if err := archiveBundle(filepath.Join(staging, version), s.archiveDir("intel"), version); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(staging, version), filepath.Join(inbox, version)); err != nil {
			return err
		}
		res.Version, res.Changed = version, true
		return nil
	})
	return res, err
}

// RunIntelPublisher republishes the snapshot whenever the indicators change (feed refreshes,
// expiries, dashboard edits). It runs in the API because the API holds the signing key.
func (s *Server) RunIntelPublisher(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if res, err := s.PublishIntel(ctx, false); err != nil {
			s.Logger.Error("intel snapshot not published", "err", err)
		} else if res.Changed {
			s.Logger.Info("intel snapshot published", "version", res.Version, "entries", res.Entries, "blocks", res.Blocks)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- status ----

type intelSource struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Format      string     `json:"format"`
	URL         *string    `json:"url"`
	Reliability float64    `json:"reliability"`
	Enabled     bool       `json:"enabled"`
	Interval    int        `json:"interval_seconds"`
	TTL         int        `json:"ttl_seconds"`
	Terms       string     `json:"terms"`
	Builtin     bool       `json:"builtin"`
	LastAttempt *time.Time `json:"last_attempt_at"`
	LastSuccess *time.Time `json:"last_success_at"`
	LastError   *string    `json:"last_error"`
	LastCount   *int       `json:"last_count"`
	Active      int        `json:"active"`
}

func (s *Server) intelAgentState() map[string]any {
	b, err := os.ReadFile(filepath.Join(s.BundlesDir, "intel", "state.json"))
	if err != nil {
		return map[string]any{"available": false}
	}
	var st struct {
		Current string `json:"current"`
		Entries int    `json:"entries"`
		History []struct {
			Time    time.Time `json:"time"`
			Version string    `json:"version"`
			Action  string    `json:"action"`
			Reason  string    `json:"reason"`
		} `json:"history"`
	}
	if json.Unmarshal(b, &st) != nil {
		return map[string]any{"available": false}
	}
	if len(st.History) > 10 {
		st.History = st.History[len(st.History)-10:]
	}
	slices.Reverse(st.History)
	return map[string]any{"available": true, "current": st.Current, "entries": st.Entries, "history": st.History}
}

func (s *Server) handleIntelStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var sources []intelSource
	// Counts cover the global feeds and this organization's own entries (RLS, ADR-0015).
	err := s.withOrg(ctx, sessionFrom(r).OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.name, s.kind, s.format, s.url, s.reliability::float8, s.enabled, s.interval_seconds,
			s.ttl_seconds, s.terms, s.builtin, s.last_attempt_at, s.last_success_at, s.last_error, s.last_count,
			(SELECT count(*) FROM threat_indicators i WHERE i.source_id = s.id AND i.expires_at > $1)::int
			FROM intel_sources s ORDER BY s.builtin DESC, s.name`, s.now())
		if err != nil {
			return err
		}
		sources, err = pgx.CollectRows(rows, pgx.RowToStructByPos[intelSource])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var snap map[string]any
	var version string
	var created time.Time
	var entries, blocks, scores, allows int
	err = s.Pool.QueryRow(ctx, `SELECT version, created_at, entries, blocks, scores, allows FROM intel_snapshots ORDER BY version DESC LIMIT 1`).
		Scan(&version, &created, &entries, &blocks, &scores, &allows)
	switch {
	case err == pgx.ErrNoRows:
	case err != nil:
		s.fail(w, r, err)
		return
	default:
		snap = map[string]any{"version": version, "created_at": created, "entries": entries, "blocks": blocks, "scores": scores, "allows": allows}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources, "snapshot": snap, "agent": s.intelAgentState(),
		"block_threshold": intel.BlockThreshold})
}

// ---- lookup ----

func (s *Server) handleIntelLookup(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(strings.TrimSpace(r.URL.Query().Get("ip")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ip: invalid address")
		return
	}
	addr = addr.Unmap()
	now := s.now()
	sess := sessionFrom(r)
	tx, err := s.Pool.Begin(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	if _, err := tx.Exec(r.Context(), "SELECT set_config('app.org_id', $1, true)", sess.OrgID); err != nil {
		s.fail(w, r, err)
		return
	}
	// Global feeds and this organization's entries only (RLS): another organization's never show.
	rows, err := tx.Query(r.Context(), `SELECT i.cidr::text, s.name, s.kind, s.reliability::float8, s.enabled, i.first_seen, i.last_seen, i.expires_at,
		coalesce(i.org_id::text, '')
		FROM threat_indicators i JOIN intel_sources s ON s.id = i.source_id
		WHERE i.cidr >>= $1::inet AND i.expires_at > $2::timestamptz - interval '7 days'
		ORDER BY masklen(i.cidr) DESC, s.name LIMIT 200`, addr.String(), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	type match struct {
		CIDR        string    `json:"cidr"`
		Source      string    `json:"source"`
		Kind        string    `json:"kind"`
		Reliability float64   `json:"reliability"`
		Enabled     bool      `json:"enabled"`
		FirstSeen   time.Time `json:"first_seen"`
		LastSeen    time.Time `json:"last_seen"`
		Expires     time.Time `json:"expires_at"`
		Active      bool      `json:"active"`
	}
	var matches []match
	var inds []intel.Indicator
	for rows.Next() {
		var m match
		var org string
		if err := rows.Scan(&m.CIDR, &m.Source, &m.Kind, &m.Reliability, &m.Enabled, &m.FirstSeen, &m.LastSeen, &m.Expires, &org); err != nil {
			rows.Close()
			s.fail(w, r, err)
			return
		}
		m.Active = m.Enabled && m.Expires.After(now)
		matches = append(matches, m)
		if m.Active {
			inds = append(inds, intel.Indicator{Prefix: netip.MustParsePrefix(m.CIDR), Source: m.Source, Kind: m.Kind, Reliability: m.Reliability, Expires: m.Expires, Org: org})
		}
	}
	if err := rows.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	// The verdict the next snapshot gives this address (same rules as the data plane).
	t, err := tableFrom(intel.Build(inds, now))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := t.LookupOrg(addr, sess.OrgID, now)
	writeJSON(w, http.StatusOK, map[string]any{"ip": addr.String(), "matches": matches,
		"verdict": map[string]any{"action": v.Action, "score": v.Score, "cidr": v.CIDR, "sources": v.Sources}})
}

func tableFrom(entries []dp.Entry) (*dp.Table, error) {
	raw, err := json.Marshal(dp.Snapshot{Format: dp.Format, Entries: entries})
	if err != nil {
		return nil, err
	}
	return dp.Parse(raw)
}

// ---- manual entries ----

var intelNoteRE = regexp.MustCompile(`^[\p{L}\p{N} .,:;()/_#'-]{3,200}$`)

type intelEntry struct {
	ID        int64      `json:"id"`
	CIDR      string     `json:"cidr"`
	Action    string     `json:"action"`
	Note      *string    `json:"note"`
	CreatedBy *string    `json:"created_by"`
	FirstSeen time.Time  `json:"created_at"`
	Expires   time.Time  `json:"expires_at"`
	Active    bool       `json:"active"`
	Removed   *time.Time `json:"-"`
}

func (s *Server) handleIntelEntries(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	var entries []intelEntry
	// This organization's manual entries only (RLS, ADR-0015).
	err := s.withOrg(r.Context(), sessionFrom(r).OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT i.id, i.cidr::text, CASE s.name WHEN 'manual' THEN 'block' ELSE 'allow' END,
			i.note, i.created_by::text, i.first_seen, i.expires_at, i.expires_at > $1, NULL::timestamptz
			FROM threat_indicators i JOIN intel_sources s ON s.id = i.source_id
			WHERE s.name IN ('manual','manual-allow') AND i.expires_at > $1::timestamptz - interval '7 days'
			ORDER BY i.expires_at > $1 DESC, i.first_seen DESC LIMIT 500`, now)
		if err != nil {
			return err
		}
		entries, err = pgx.CollectRows(rows, pgx.RowToStructByPos[intelEntry])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

type intelEntryReq struct {
	CIDR       string `json:"cidr"`
	Action     string `json:"action"`
	TTLMinutes int    `json:"ttl_minutes"`
	Note       string `json:"note"`
}

func (s *Server) handleIntelEntryAdd(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req intelEntryReq
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := intel.ParsePrefix(strings.TrimSpace(req.CIDR))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "cidr: "+err.Error())
		return
	}
	source := ""
	switch req.Action {
	case "block":
		// A manual block is limited to a /16 (IPv4) or /32 (IPv6): a typo must not cut off a continent.
		if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32) {
			writeErr(w, http.StatusUnprocessableEntity, "cidr: manual blocks are limited to /16 (IPv4) and /32 (IPv6)")
			return
		}
		for _, prot := range intel.Protected {
			if prot.Overlaps(p) {
				writeErr(w, http.StatusUnprocessableEntity, "cidr: protected range")
				return
			}
		}
		source = "manual"
	case "allow":
		source = "manual-allow"
	default:
		writeErr(w, http.StatusUnprocessableEntity, "action must be block or allow")
		return
	}
	if req.TTLMinutes < 1 || req.TTLMinutes > 525600 {
		writeErr(w, http.StatusUnprocessableEntity, "ttl_minutes must be 1-525600")
		return
	}
	if !intelNoteRE.MatchString(req.Note) {
		writeErr(w, http.StatusUnprocessableEntity, "a note of 3-200 plain characters is required")
		return
	}
	now := s.now()
	expires := now.Add(time.Duration(req.TTLMinutes) * time.Minute)
	var id int64
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO threat_indicators (source_id, cidr, first_seen, last_seen, expires_at, note, created_by, org_id)
			SELECT id, $2::cidr, $3, $3, $4, $5, $6, $7 FROM intel_sources WHERE name = $1
			ON CONFLICT (source_id, cidr, (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid)))
			DO UPDATE SET last_seen = $3, expires_at = $4, note = $5, created_by = $6
			RETURNING id`, source, p.String(), now, expires, req.Note, sess.UserID, sess.OrgID).Scan(&id); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "intel.entry.add", "intel_entry", strconv.FormatInt(id, 10),
			map[string]any{"cidr": p.String(), "action": req.Action, "expires_at": expires.UTC(), "note": req.Note})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.PublishIntel(r.Context(), false)
	if err != nil {
		s.Logger.Error("intel snapshot not published after entry", "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "cidr": p.String(), "expires_at": expires.UTC(), "snapshot": res})
}

func (s *Server) handleIntelEntryRemove(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	now := s.now()
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var cidr string
		err := tx.QueryRow(r.Context(), `UPDATE threat_indicators i SET expires_at = $2
			FROM intel_sources s WHERE s.id = i.source_id AND s.name IN ('manual','manual-allow') AND i.id = $1 AND i.expires_at > $2
			RETURNING i.cidr::text`, id, now).Scan(&cidr)
		if err == pgx.ErrNoRows {
			return errf(http.StatusNotFound, "not found")
		}
		if err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "intel.entry.remove", "intel_entry", strconv.FormatInt(id, 10), map[string]any{"cidr": cidr})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.PublishIntel(r.Context(), false)
	if err != nil {
		s.Logger.Error("intel snapshot not published after removal", "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": id, "snapshot": res})
}

func (s *Server) handleIntelPublish(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	res, err := s.PublishIntel(r.Context(), true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		return s.record(r.Context(), tx, sess, "intel.publish", "intel_snapshot", res.Version, map[string]any{"entries": res.Entries, "blocks": res.Blocks})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- sources ----

var sourceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

type intelSourceReq struct {
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Format      string  `json:"format"`
	URL         string  `json:"url"`
	Reliability float64 `json:"reliability"`
	Interval    int     `json:"interval_seconds"`
	TTL         int     `json:"ttl_seconds"`
	Terms       string  `json:"terms"`
}

func (s *Server) checkFeedURL(u string) error {
	f := s.IntelURLs
	if f == nil {
		f = &intel.Fetcher{}
	}
	if len(u) > 2000 {
		return fmt.Errorf("URL too long")
	}
	return f.CheckURL(u)
}

func validInterval(interval, ttl int) error {
	switch {
	case interval < 60 || interval > 604800:
		return fmt.Errorf("interval_seconds must be 60-604800")
	case ttl < 60 || ttl > 31536000:
		return fmt.Errorf("ttl_seconds must be 60-31536000")
	case ttl < interval:
		return fmt.Errorf("ttl_seconds must be at least interval_seconds, or entries expire between refreshes")
	}
	return nil
}

func (s *Server) handleIntelSourceCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req intelSourceReq
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	switch {
	case !sourceNameRE.MatchString(req.Name) || strings.HasPrefix(req.Name, "manual"):
		writeErr(w, http.StatusUnprocessableEntity, "invalid name")
		return
	case req.Kind != intel.KindFeed && req.Kind != intel.KindAllow:
		writeErr(w, http.StatusUnprocessableEntity, "kind must be feed or allow")
		return
	case !slices.Contains([]string{intel.FormatSpamhausDROP, intel.FormatIPList, intel.FormatPrefixesJSON}, req.Format):
		writeErr(w, http.StatusUnprocessableEntity, "unknown format")
		return
	case req.Reliability < 0 || req.Reliability > 1:
		writeErr(w, http.StatusUnprocessableEntity, "reliability must be 0-1")
		return
	case len(strings.TrimSpace(req.Terms)) < 10 || len(req.Terms) > 500:
		writeErr(w, http.StatusUnprocessableEntity, "terms: record the source's licence or terms of use (10-500 characters)")
		return
	}
	if err := s.checkFeedURL(req.URL); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "url: "+err.Error())
		return
	}
	if err := validInterval(req.Interval, req.TTL); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `INSERT INTO intel_sources (name, kind, format, url, reliability, enabled, interval_seconds, ttl_seconds, terms)
			VALUES ($1,$2,$3,$4,$5,true,$6,$7,$8) ON CONFLICT (name) DO NOTHING`,
			req.Name, req.Kind, req.Format, req.URL, req.Reliability, req.Interval, req.TTL, req.Terms)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusConflict, "a source with this name exists")
		}
		return s.record(r.Context(), tx, sess, "intel.source.create", "intel_source", req.Name,
			map[string]any{"kind": req.Kind, "format": req.Format, "url": req.URL, "reliability": req.Reliability})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": req.Name})
}

type intelSourceUpdate struct {
	Enabled     *bool    `json:"enabled"`
	Reliability *float64 `json:"reliability"`
	Interval    *int     `json:"interval_seconds"`
	TTL         *int     `json:"ttl_seconds"`
	URL         *string  `json:"url"`
}

func (s *Server) handleIntelSourceUpdate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	name := r.PathValue("name")
	var req intelSourceUpdate
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var builtin bool
		var kind string
		var rel float64
		var interval, ttl int
		var url *string
		var enabled bool
		err := tx.QueryRow(r.Context(), `SELECT builtin, kind, reliability::float8, interval_seconds, ttl_seconds, url, enabled
			FROM intel_sources WHERE name = $1 FOR UPDATE`, name).Scan(&builtin, &kind, &rel, &interval, &ttl, &url, &enabled)
		if err == pgx.ErrNoRows {
			return errf(http.StatusNotFound, "not found")
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(name, "manual") && (req.Enabled != nil || req.URL != nil || req.Interval != nil || req.TTL != nil) {
			return errf(http.StatusUnprocessableEntity, "manual sources are always on; remove their entries instead")
		}
		if builtin && req.URL != nil {
			return errf(http.StatusUnprocessableEntity, "the URL of a built-in source is fixed (its terms were reviewed for that URL)")
		}
		changes := map[string]any{}
		if req.Enabled != nil {
			enabled = *req.Enabled
			changes["enabled"] = enabled
		}
		if req.Reliability != nil {
			if *req.Reliability < 0 || *req.Reliability > 1 {
				return errf(http.StatusUnprocessableEntity, "reliability must be 0-1")
			}
			rel = *req.Reliability
			changes["reliability"] = rel
		}
		if req.Interval != nil {
			interval = *req.Interval
			changes["interval_seconds"] = interval
		}
		if req.TTL != nil {
			ttl = *req.TTL
			changes["ttl_seconds"] = ttl
		}
		if err := validInterval(interval, ttl); err != nil {
			return errf(http.StatusUnprocessableEntity, "%s", err.Error())
		}
		if req.URL != nil {
			if err := s.checkFeedURL(*req.URL); err != nil {
				return errf(http.StatusUnprocessableEntity, "url: %s", err.Error())
			}
			url = req.URL
			changes["url"] = *url
		}
		if len(changes) == 0 {
			return errf(http.StatusUnprocessableEntity, "nothing to change")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE intel_sources SET enabled=$2, reliability=$3, interval_seconds=$4, ttl_seconds=$5, url=$6, updated_at=$7
			WHERE name=$1`, name, enabled, rel, interval, ttl, url, s.now()); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "intel.source.update", "intel_source", name, changes)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.PublishIntel(r.Context(), false)
	if err != nil {
		s.Logger.Error("intel snapshot not published after source change", "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "snapshot": res})
}
