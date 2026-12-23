package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/controlplane/authn"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

// Platform administration, nodes and usage (Phase 9, ADR-0015). Platform users belong to the
// provider organization; they manage organizations and nodes but never read tenant content.

var (
	slugRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	orgNameRE  = regexp.MustCompile(`^[\p{L}\p{N} .,&()'/_-]{2,120}$`)
	nodeNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	uuidRE     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// recordFor appends an audit record to another organization's chain on behalf of a platform user.
func (s *Server) recordFor(ctx context.Context, org string, sess *Session, action, objType, objID string, detail map[string]any) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", org); err != nil {
			return err
		}
		if detail == nil {
			detail = map[string]any{}
		}
		detail["platform_org"] = sess.OrgID
		return audit.Append(ctx, tx, audit.Record{OrgID: org, ActorType: "platform", ActorID: "", ActorEmail: sess.Email,
			Action: action, ObjectType: objType, ObjectID: objID, Detail: detail, IP: sess.IP, UserAgent: sess.UserAgent})
	})
}

// ---- organizations ----

func (s *Server) handlePlatformOrgs(w http.ResponseWriter, r *http.Request) {
	type org struct {
		ID              string     `json:"id"`
		Name            string     `json:"name"`
		Slug            string     `json:"slug"`
		Status          string     `json:"status"`
		Provider        bool       `json:"provider"`
		CreatedAt       time.Time  `json:"created_at"`
		Users           int        `json:"users"`
		Sites           int        `json:"sites"`
		LastPublication *time.Time `json:"last_publication"`
		MaxInspections  *int       `json:"max_inspections"`
		NodePool        *string    `json:"node_pool"`
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT id::text, name, slug, status, provider, created_at, users::int, sites::int, last_publication,
		max_inspections, node_pool FROM platform_orgs()`)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[org])
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"organizations": list})
}

func (s *Server) handlePlatformOrgCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Name, req.Slug = strings.TrimSpace(req.Name), strings.ToLower(strings.TrimSpace(req.Slug))
	if !orgNameRE.MatchString(req.Name) || !slugRE.MatchString(req.Slug) {
		writeErr(w, http.StatusBadRequest, "name of 2-120 plain characters and slug of 2-63 lower-case letters, digits or dashes required")
		return
	}
	var id string
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO organizations (name, slug, created_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id::text`,
			req.Name, req.Slug, sess.UserID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "an organization with this slug exists")
		}
		if err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.org.create", "organization", id, map[string]any{"name": req.Name, "slug": req.Slug})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.recordFor(r.Context(), id, sess, "platform.org.create", "organization", id, map[string]any{"name": req.Name}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "slug": req.Slug})
}

// targetOrg returns the organization of the path and whether it is the provider.
func (s *Server) targetOrg(ctx context.Context, id string) (status string, provider bool, err error) {
	if !uuidRE.MatchString(id) {
		return "", false, errf(http.StatusNotFound, "organization not found")
	}
	err = s.Pool.QueryRow(ctx, `SELECT status, provider FROM organizations WHERE id = $1`, id).Scan(&status, &provider)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, errf(http.StatusNotFound, "organization not found")
	}
	return status, provider, err
}

// handlePlatformOrgUpdate suspends or reactivates an organization. Suspension revokes its sessions
// and drops its sites from the next publication (fail closed: unknown hosts answer 421).
func (s *Server) handlePlatformOrgUpdate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if (req.Status != "active" && req.Status != "suspended") || !reasonRE.MatchString(strings.TrimSpace(req.Reason)) {
		writeErr(w, http.StatusBadRequest, "status active or suspended and a reason of 3-500 characters required")
		return
	}
	_, provider, err := s.targetOrg(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if provider {
		writeErr(w, http.StatusConflict, "the provider organization cannot be suspended")
		return
	}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE organizations SET status = $2 WHERE id = $1`, id, req.Status); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.org."+req.Status, "organization", id, map[string]any{"reason": req.Reason})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Status == "suspended" {
		if err := s.withOrg(r.Context(), id, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL`)
			return err
		}); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := s.recordFor(r.Context(), id, sess, "platform.org."+req.Status, "organization", id, map[string]any{"reason": req.Reason}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": req.Status, "publish_required": true})
}

// handlePlatformOrgPool places an organization on a dedicated node pool, or back on the shared one
// (null), ADR-0021. Its sites then reach only that pool's nodes and leave every other node, at the
// next publication. A dedicated pool must have an enabled node, or the sites would be served nowhere.
func (s *Server) handlePlatformOrgPool(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Pool   *string `json:"pool"`
		Reason string  `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Pool != nil && *req.Pool == SharedPool {
		req.Pool = nil
	}
	if (req.Pool != nil && !poolRE.MatchString(*req.Pool)) || !reasonRE.MatchString(strings.TrimSpace(req.Reason)) {
		writeErr(w, http.StatusBadRequest, "pool of 2-63 lower-case letters, digits or dashes (or null for the shared pool), and a reason of 3-500 characters required")
		return
	}
	if _, _, err := s.targetOrg(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"pool": req.Pool, "reason": req.Reason}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if req.Pool != nil {
			var n int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM waf_nodes WHERE pool = $1 AND disabled_at IS NULL`, *req.Pool).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return errf(http.StatusConflict, "pool %s has no enabled node: enrol one first", *req.Pool)
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE organizations SET node_pool = $2 WHERE id = $1`, id, req.Pool); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.org.pool", "organization", id, detail)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.recordFor(r.Context(), id, sess, "platform.org.pool", "organization", id, detail); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "node_pool": req.Pool, "publish_required": true})
}

// handlePlatformOrgLimits sets an organization's share of every node: how many of its requests may
// be in inspection at once across its sites (L-050). null removes the bound. Takes effect at the
// next publication.
func (s *Server) handlePlatformOrgLimits(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		MaxInspections *int   `json:"max_inspections"`
		Reason         string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if (req.MaxInspections != nil && (*req.MaxInspections < 1 || *req.MaxInspections > 4096)) || !reasonRE.MatchString(strings.TrimSpace(req.Reason)) {
		writeErr(w, http.StatusBadRequest, "max_inspections 1-4096 or null, and a reason of 3-500 characters required")
		return
	}
	if _, _, err := s.targetOrg(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"max_inspections": req.MaxInspections, "reason": req.Reason}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE organizations SET max_inspections = $2 WHERE id = $1`, id, req.MaxInspections); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.org.limits", "organization", id, detail)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.recordFor(r.Context(), id, sess, "platform.org.limits", "organization", id, detail); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "max_inspections": req.MaxInspections, "publish_required": true})
}

// handlePlatformOrgAdmin creates an organization's administrator (delegated administration): a
// one-time temporary password; MFA is enrolled at first login.
func (s *Server) handlePlatformOrgAdmin(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Email string `json:"email"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !emailRE.MatchString(email) || len(email) > 254 {
		writeErr(w, http.StatusBadRequest, "invalid email")
		return
	}
	status, _, err := s.targetOrg(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if status != "active" {
		writeErr(w, http.StatusConflict, "organization is suspended")
		return
	}
	temp, err := authn.Token(12)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	hash, err := authn.HashPassword(temp)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var uid string
	err = s.withOrg(r.Context(), id, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, password_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id::text`,
			id, email, hash).Scan(&uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "a user with this email already exists in the organization")
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2,'admin')`, id, uid)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.recordFor(r.Context(), id, sess, "platform.org.admin.create", "user", uid, map[string]any{"email": email}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		return s.record(r.Context(), tx, sess, "platform.org.admin.create", "organization", id, map[string]any{"email": email})
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": uid, "temporary_password": temp})
}

// ---- usage ----

func usageDays(r *http.Request) int {
	d, err := strconv.Atoi(r.URL.Query().Get("days"))
	if err != nil || d < 1 || d > 400 {
		return 30
	}
	return d
}

// handleUsage reports the organization's measured requests per site and day, with blocked and
// detected events (ADR-0015 metering; counts come from the WAF, never estimates).
func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	since := s.now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -usageDays(r)+1)
	type row struct {
		Day      string `json:"day"`
		Site     string `json:"site"`
		Requests int64  `json:"requests"`
		Blocked  int64  `json:"blocked"`
		Detected int64  `json:"detected"`
		// Inspection load (L-018): refusals per bound, mean wait of admitted requests, and the
		// busiest minute against the site's limit.
		RefusedSite  int64   `json:"refused_site"`
		RefusedOrg   int64   `json:"refused_org"`
		RefusedNode  int64   `json:"refused_node"`
		MeanWaitMs   float64 `json:"mean_wait_ms"`
		PeakInflight int64   `json:"peak_inflight"`
		InspectLimit int64   `json:"inspect_limit"`
		// Event pipeline (L-024): events the proxies dropped, and the fullest spool seen.
		EventsDropped int64 `json:"events_dropped"`
		SpoolPct      int64 `json:"spool_pct"`
	}
	var out []row
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `WITH u AS (SELECT date_trunc('day', ts) AS day, site_name, sum(requests) AS requests,
				sum(refused_site) AS rs, sum(refused_org) AS ro, sum(refused_node) AS rn, sum(wait_ms) AS wait,
				max(peak_inflight) AS peak, max(inspect_limit) AS lim, sum(events_dropped) AS dropped, max(spool_pct) AS spool
				FROM usage_records WHERE ts >= $1 GROUP BY 1, 2),
			e AS (SELECT date_trunc('day', ts) AS day, site_name, count(*) FILTER (WHERE action = 'blocked') AS blocked,
				count(*) FILTER (WHERE action = 'detected') AS detected FROM security_events WHERE ts >= $1 GROUP BY 1, 2)
			SELECT to_char(coalesce(u.day, e.day), 'YYYY-MM-DD'), coalesce(u.site_name, e.site_name), coalesce(u.requests, 0)::bigint,
				coalesce(e.blocked, 0)::bigint, coalesce(e.detected, 0)::bigint,
				coalesce(u.rs, 0)::bigint, coalesce(u.ro, 0)::bigint, coalesce(u.rn, 0)::bigint,
				CASE WHEN coalesce(u.requests, 0) > 0 THEN round(u.wait::numeric / u.requests, 2)::float8 ELSE 0 END,
				coalesce(u.peak, 0)::bigint, coalesce(u.lim, 0)::bigint, coalesce(u.dropped, 0)::bigint, coalesce(u.spool, 0)::bigint
			FROM u FULL JOIN e ON u.day = e.day AND u.site_name = e.site_name ORDER BY 1 DESC, 2`, since)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[row])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []row{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"since": since, "usage": out})
}

func (s *Server) handlePlatformUsage(w http.ResponseWriter, r *http.Request) {
	since := s.now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -usageDays(r)+1)
	type row struct {
		Org      string `json:"org_id"`
		Requests int64  `json:"requests"`
		Blocked  int64  `json:"blocked"`
		Detected int64  `json:"detected"`
		Refused  int64  `json:"refused"`
		Dropped  int64  `json:"events_dropped"`
		SpoolPct int64  `json:"spool_pct"`
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT org_id::text, requests, blocked, detected, refused, events_dropped, spool_pct FROM platform_usage($1)`, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"since": since, "usage": out})
}

// ---- nodes ----

func tokenHash(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	type node struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		CreatedAt  time.Time       `json:"created_at"`
		DisabledAt *time.Time      `json:"disabled_at"`
		LastSeenAt *time.Time      `json:"last_seen_at"`
		Reported   json.RawMessage `json:"reported"`
		Pool       string          `json:"pool"`
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT id::text, name, created_at, disabled_at, last_seen_at, reported, pool FROM waf_nodes ORDER BY pool, name`)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[node])
	if err != nil {
		s.fail(w, r, err)
		return
	}
	latest := map[string]string{SharedPool: latestArchive(s.poolArchiveDir(SharedPool))}
	for _, n := range list {
		latest[n.Pool] = latestArchive(s.poolArchiveDir(n.Pool))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": list, "latest_bundle": latest[SharedPool], "latest_bundles": latest,
		"latest_intel": latestArchive(s.archiveDir("intel"))})
}

func (s *Server) handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		Name string `json:"name"`
		Pool string `json:"pool"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Pool == "" {
		req.Pool = SharedPool
	}
	if !nodeNameRE.MatchString(req.Name) || !poolRE.MatchString(req.Pool) {
		writeErr(w, http.StatusBadRequest, "node name and pool: 2-63 lower-case letters, digits or dashes")
		return
	}
	token, err := authn.Token(32)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var id string
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO waf_nodes (name, token_sha256, created_by, pool) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING id::text`,
			req.Name, tokenHash(token), sess.UserID, req.Pool).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "a node with this name exists")
		}
		if err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.node.create", "node", id, map[string]any{"name": req.Name, "pool": req.Pool})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": req.Name, "pool": req.Pool, "token": token})
}

// handleNodePool moves a node to another pool (ADR-0021). The node keeps what it runs until the next
// publication, which builds every pool's bundle under one new version (agents refuse older ones).
// The last enabled node of a pool that still has organizations cannot leave it.
func (s *Server) handleNodePool(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Pool   string `json:"pool"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !uuidRE.MatchString(id) {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	if !poolRE.MatchString(req.Pool) || !reasonRE.MatchString(strings.TrimSpace(req.Reason)) {
		writeErr(w, http.StatusBadRequest, "pool of 2-63 lower-case letters, digits or dashes and a reason of 3-500 characters required")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var from string
		var disabled bool
		err := tx.QueryRow(r.Context(), `SELECT pool, disabled_at IS NOT NULL FROM waf_nodes WHERE id = $1 FOR UPDATE`, id).Scan(&from, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "node not found")
		}
		if err != nil {
			return err
		}
		if from == req.Pool {
			return errf(http.StatusConflict, "the node is already in pool %s", req.Pool)
		}
		if from != SharedPool && !disabled {
			var others, orgs int
			if err := tx.QueryRow(r.Context(), `SELECT (SELECT count(*) FROM waf_nodes WHERE pool = $1 AND disabled_at IS NULL AND id <> $2),
				(SELECT count(*) FROM organizations WHERE node_pool = $1)`, from, id).Scan(&others, &orgs); err != nil {
				return err
			}
			if others == 0 && orgs > 0 {
				return errf(http.StatusConflict, "the last node of pool %s cannot leave it while organizations are placed there", from)
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE waf_nodes SET pool = $2 WHERE id = $1`, id, req.Pool); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "platform.node.pool", "node", id, map[string]any{"from": from, "pool": req.Pool, "reason": req.Reason})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "pool": req.Pool, "publish_required": true})
}

func (s *Server) handleNodeDisable(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	if !uuidRE.MatchString(id) {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE waf_nodes SET disabled_at = now() WHERE id = $1 AND disabled_at IS NULL`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusNotFound, "node not found or already disabled")
		}
		return s.record(r.Context(), tx, sess, "platform.node.disable", "node", id, nil)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disabled": true})
}

// nodeAuth authenticates a node by its bearer token (no session, no cookie, so no CSRF surface).
func (s *Server) nodeAuth(next func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(tok) < 32 || len(tok) > 128 {
			writeErr(w, http.StatusUnauthorized, "node token required")
			return
		}
		var id string
		var stored []byte
		err := s.Pool.QueryRow(r.Context(), `UPDATE waf_nodes SET last_seen_at = now() WHERE token_sha256 = $1 AND disabled_at IS NULL
			RETURNING id::text, token_sha256`, tokenHash(tok)).Scan(&id, &stored)
		if err != nil || subtle.ConstantTimeCompare(stored, tokenHash(tok)) != 1 {
			writeErr(w, http.StatusUnauthorized, "unknown or disabled node")
			return
		}
		next(w, r, id)
	})
}

func (s *Server) archiveDir(kind string) string { return filepath.Join(s.BundlesDir, "archive", kind) }

// SharedPool is the node pool of every node and organization not placed elsewhere (ADR-0021).
const SharedPool = "shared"

var poolRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// poolArchiveDir holds a pool's bundle archives; the shared pool keeps the original location.
func (s *Server) poolArchiveDir(pool string) string {
	if pool == SharedPool {
		return s.archiveDir("bundles")
	}
	return filepath.Join(s.BundlesDir, "archive", "pools", pool, "bundles")
}

// nodePoolDir is the bundle archive directory of the authenticated node's pool.
func (s *Server) nodePoolDir(ctx context.Context, id string) (string, error) {
	var pool string
	if err := s.Pool.QueryRow(ctx, `SELECT pool FROM waf_nodes WHERE id = $1`, id).Scan(&pool); err != nil {
		return "", err
	}
	if !poolRE.MatchString(pool) {
		return "", fmt.Errorf("invalid pool %q", pool)
	}
	return s.poolArchiveDir(pool), nil
}

// latestArchive returns the highest version archived (versions sort as strings).
func latestArchive(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var vs []string
	for _, e := range entries {
		if v, ok := strings.CutSuffix(e.Name(), ".tar.gz"); ok && bundle.ValidVersion(v) {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		return ""
	}
	sort.Strings(vs)
	return vs[len(vs)-1]
}

// archiveBundle packs a written (signed) bundle directory for nodes that pull, and keeps the last 50.
func archiveBundle(src, dir, version string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, version+".tar.gz.tmp")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	tw := tar.NewWriter(zw)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err == nil {
		err = tw.Close()
	}
	if err == nil {
		err = zw.Close()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("archive bundle %s: %w", version, err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, version+".tar.gz")); err != nil {
		return err
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tar.gz") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for len(names) > 50 {
		_ = os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
	return nil
}

func (s *Server) handleNodeSync(w http.ResponseWriter, r *http.Request, id string) {
	dir, err := s.nodePoolDir(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"bundle": latestArchive(dir), "intel": latestArchive(s.archiveDir("intel"))})
}

func (s *Server) nodeDownload(kind string) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, id string) {
		v := r.PathValue("version")
		if !bundle.ValidVersion(v) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		dir := s.archiveDir(kind)
		if kind == "bundles" { // only the node's own pool (ADR-0021)
			var err error
			if dir, err = s.nodePoolDir(r.Context(), id); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		f, err := os.Open(filepath.Join(dir, v+".tar.gz"))
		if err != nil {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = io.Copy(w, f)
	}
}

// handleNodeStatus stores what a node reports (applied versions, probe address).
func (s *Server) handleNodeStatus(w http.ResponseWriter, r *http.Request, id string) {
	var rep struct {
		Current      string `json:"current"`
		LastGood     string `json:"last_good"`
		IntelCurrent string `json:"intel_current"`
		ProbeSource  string `json:"probe_source"`
		Agent        string `json:"agent"`
	}
	if err := decode(r, &rep); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, v := range []string{rep.Current, rep.LastGood, rep.IntelCurrent} {
		if v != "" && v != "bootstrap" && !bundle.ValidVersion(v) {
			writeErr(w, http.StatusBadRequest, "invalid version")
			return
		}
	}
	if len(rep.ProbeSource) > 64 || len(rep.Agent) > 64 {
		writeErr(w, http.StatusBadRequest, "invalid report")
		return
	}
	raw, _ := json.Marshal(map[string]any{"current": rep.Current, "last_good": rep.LastGood, "intel_current": rep.IntelCurrent,
		"probe_source": rep.ProbeSource, "agent": rep.Agent, "at": s.now().UTC()})
	if _, err := s.Pool.Exec(r.Context(), `UPDATE waf_nodes SET reported = $2 WHERE id = $1`, id, raw); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// nodeProbeSources lists the probe addresses nodes reported (never blocked automatically).
func (s *Server) nodeProbeSources(ctx context.Context) []string {
	rows, err := s.Pool.Query(ctx, `SELECT reported->>'probe_source' FROM waf_nodes WHERE disabled_at IS NULL AND reported ? 'probe_source'`)
	if err != nil {
		return nil
	}
	out, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	return out
}
