package api

import (
	"context"
	"encoding/json"
	"errors"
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

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/controlplane/authn"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/publish"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

// ---- overview and events ----

type count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func collectCounts(tx pgx.Tx, r *http.Request, q string, args ...any) ([]count, error) {
	rows, err := tx.Query(r.Context(), q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (count, error) {
		var c count
		err := row.Scan(&c.Key, &c.Count)
		return c, err
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	hours := 24
	if v, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && v >= 1 && v <= 720 {
		hours = v
	}
	since := s.now().Add(-time.Duration(hours) * time.Hour)
	out := map[string]any{"hours": hours}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var err error
		queries := map[string]string{
			"by_action":   `SELECT action, count(*) FROM security_events WHERE ts >= $1 GROUP BY 1 ORDER BY 2 DESC`,
			"by_category": `SELECT CASE WHEN category = '' THEN 'other' ELSE category END, count(*) FROM security_events WHERE ts >= $1 GROUP BY 1 ORDER BY 2 DESC LIMIT 12`,
			"by_site":     `SELECT site_name, count(*) FROM security_events WHERE ts >= $1 GROUP BY 1 ORDER BY 2 DESC LIMIT 12`,
			"top_ips":     `SELECT host(src_ip), count(*) FROM security_events WHERE ts >= $1 AND src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10`,
			"timeline":    `SELECT to_char(date_trunc('hour', ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:00"Z"'), count(*) FROM security_events WHERE ts >= $1 GROUP BY 1 ORDER BY 1`,
		}
		for k, q := range queries {
			if out[k], err = collectCounts(tx, r, q, since); err != nil {
				return err
			}
		}
		var sites, enforcing int
		if err := tx.QueryRow(r.Context(), `SELECT count(*), count(*) FILTER (WHERE config->>'mode' = 'block') FROM sites WHERE config IS NOT NULL`).Scan(&sites, &enforcing); err != nil {
			return err
		}
		out["sites"], out["sites_blocking"] = sites, enforcing
		// Inspection saturation in the last 15 minutes (L-018): refusals, or a minute at 80 % or more
		// of the site's limit — the warning comes before requests are refused.
		// The same for the event pipeline (L-024): events dropped, or the spool 80 % full.
		type loadAlert struct {
			Site          string `json:"site"`
			Refused       int64  `json:"refused"`
			PeakInflight  int64  `json:"peak_inflight"`
			InspectLimit  int64  `json:"inspect_limit"`
			EventsDropped int64  `json:"events_dropped"`
			SpoolPct      int64  `json:"spool_pct"`
		}
		rows, err := tx.Query(r.Context(), `SELECT site_name, sum(refused_site + refused_org + refused_node)::bigint, max(peak_inflight)::bigint, max(inspect_limit)::bigint,
			sum(events_dropped)::bigint, max(spool_pct)::bigint
			FROM usage_records WHERE ts >= $1 GROUP BY 1
			HAVING sum(refused_site + refused_org + refused_node) > 0 OR max(peak_inflight * 5) >= max(inspect_limit * 4) AND max(inspect_limit) > 0
				OR sum(events_dropped) > 0 OR max(spool_pct) >= 80
			ORDER BY 2 DESC, 1`, s.now().Add(-15*time.Minute))
		if err != nil {
			return err
		}
		alerts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[loadAlert])
		if err != nil {
			return err
		}
		if alerts == nil {
			alerts = []loadAlert{}
		}
		out["load_alerts"] = alerts
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out["bundle"] = s.bundleState()
	writeJSON(w, http.StatusOK, out)
}

type eventRow struct {
	TS        time.Time       `json:"ts"`
	EventID   string          `json:"event_id"`
	Site      string          `json:"site"`
	Host      string          `json:"host"`
	SrcIP     string          `json:"src_ip"`
	Method    string          `json:"method"`
	URI       string          `json:"uri"`
	Status    *int16          `json:"status"`
	Source    *string         `json:"status_source"`
	Action    string          `json:"action"`
	Severity  string          `json:"severity"`
	Anomaly   *int32          `json:"anomaly_score"`
	RuleIDs   []int32         `json:"rule_ids"`
	Category  string          `json:"category"`
	UserAgent string          `json:"user_agent"`
	Detail    json.RawMessage `json:"detail"`
}

var categoryRE = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	q := r.URL.Query()
	where := []string{"true"}
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if v := q.Get("site"); v != "" {
		add("site_name = ?", v)
	}
	if v := q.Get("action"); v == "blocked" || v == "detected" {
		add("action = ?", v)
	}
	if v := q.Get("category"); categoryRE.MatchString(v) {
		add("category = ?", v)
	}
	if v := q.Get("ip"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid ip")
			return
		}
		add("src_ip = ?", a)
	}
	if v := q.Get("rule"); v != "" {
		id, err := strconv.Atoi(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid rule")
			return
		}
		add("? = ANY(rule_ids)", int32(id))
	}
	if v := q.Get("q"); v != "" {
		// Literal substring search: LIKE wildcards in the input are escaped.
		esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(capStr(v, 200))
		add("uri ILIKE '%' || ? || '%'", esc)
	}
	from := s.now().Add(-24 * time.Hour)
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid from (RFC 3339)")
			return
		}
		from = t
	}
	add("ts >= ?", from)
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid to (RFC 3339)")
			return
		}
		add("ts < ?", t)
	}
	limit := 100
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v >= 1 && v <= 500 {
		limit = v
	}
	var events []eventRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT ts, event_id, site_name, host, coalesce(host(src_ip), ''), method, uri, status, status_source, action, severity,
			anomaly_score, rule_ids, category, user_agent, detail FROM security_events WHERE `+strings.Join(where, " AND ")+
			` ORDER BY ts DESC LIMIT `+strconv.Itoa(limit), args...)
		if err != nil {
			return err
		}
		events, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (eventRow, error) {
			var e eventRow
			err := row.Scan(&e.TS, &e.EventID, &e.Site, &e.Host, &e.SrcIP, &e.Method, &e.URI, &e.Status, &e.Source, &e.Action, &e.Severity,
				&e.Anomaly, &e.RuleIDs, &e.Category, &e.UserAgent, &e.Detail)
			return e, err
		})
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if events == nil {
		events = []eventRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "limit": limit})
}

// ---- sites ----

type siteRow struct {
	Name      string          `json:"name"`
	Status    string          `json:"status"`
	Config    json.RawMessage `json:"config"`
	UpdatedAt *time.Time      `json:"updated_at"`
	// Published: the saved configuration is what the node runs; false means unpublished changes.
	Published   bool       `json:"published"`
	PublishedAt *time.Time `json:"published_at"`
}

func (s *Server) handleSitesList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var sites []siteRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT name, status, coalesce(config, '{}'::jsonb), updated_at,
			config IS NOT DISTINCT FROM published_config, published_at FROM sites ORDER BY name`)
		if err != nil {
			return err
		}
		sites, err = pgx.CollectRows(rows, pgx.RowToStructByPos[siteRow])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if sites == nil {
		sites = []siteRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

// validateNode checks the site in the context of every other active site of the node (hostnames
// must be unique node-wide) using the same validation the bundle builder applies.
func (s *Server) validateNode(tx pgx.Tx, r *http.Request, site sitecfg.Site, replacing string) (sitecfg.Site, error) {
	rows, err := tx.Query(r.Context(), `SELECT org_id::text, name, config FROM node_site_drafts()`)
	if err != nil {
		return site, err
	}
	type nodeSite struct {
		Org    string
		Name   string
		Config json.RawMessage
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[nodeSite])
	if err != nil {
		return site, err
	}
	var list []sitecfg.Site
	for _, n := range all {
		if n.Name == replacing && n.Org == sessionFrom(r).OrgID { // only the caller's own site is replaced
			continue
		}
		var other sitecfg.Site
		if err := json.Unmarshal(n.Config, &other); err != nil {
			return site, err
		}
		list = append(list, other)
	}
	list = append(list, site)
	acme := s.ACME
	if acme.Email == "" {
		acme.Email = "unset@invalid.example" // only to validate sites when ACME is not configured
	}
	raw, err := publish.MarshalConfig(acme, s.TrustedProxies, list)
	if err != nil {
		return site, err
	}
	cfg, err := sitecfg.Parse(raw)
	if err != nil {
		return site, errf(http.StatusUnprocessableEntity, "%s", err.Error())
	}
	return cfg.Sites[len(cfg.Sites)-1], nil // normalised (defaults applied, hosts lower-cased)
}

func (s *Server) handleSiteCreate(w http.ResponseWriter, r *http.Request) { s.upsertSite(w, r, "") }

func (s *Server) handleSiteUpdate(w http.ResponseWriter, r *http.Request) {
	s.upsertSite(w, r, r.PathValue("name"))
}

func (s *Server) upsertSite(w http.ResponseWriter, r *http.Request, name string) {
	sess := sessionFrom(r)
	var site sitecfg.Site
	if err := decode(r, &site); err != nil {
		s.fail(w, r, err)
		return
	}
	if name != "" && site.Name != name {
		writeErr(w, http.StatusBadRequest, "renaming a site is not supported; create a new one")
		return
	}
	site.Org = "" // the organization comes from the session at publication, never from the request
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if name != "" { // another organization's site is not found, whatever its configuration
			var exists bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM sites WHERE name = $1)`, name).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return errf(http.StatusNotFound, "site not found")
			}
		}
		norm, err := s.validateNode(tx, r, site, name)
		if err != nil {
			return err
		}
		cfg, err := json.Marshal(norm)
		if err != nil {
			return err
		}
		action := "site.update"
		if name == "" {
			action = "site.create"
			tag, err := tx.Exec(r.Context(), `INSERT INTO sites (org_id, name, config, updated_at, updated_by) VALUES ($1,$2,$3,now(),$4)
				ON CONFLICT DO NOTHING`, sess.OrgID, norm.Name, cfg, sess.UserID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errf(http.StatusConflict, "a site with this name already exists")
			}
		} else {
			tag, err := tx.Exec(r.Context(), `UPDATE sites SET config = $2, updated_at = now(), updated_by = $3 WHERE name = $1`, name, cfg, sess.UserID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errf(http.StatusNotFound, "site not found")
			}
		}
		return s.record(r.Context(), tx, sess, action, "site", norm.Name, map[string]any{"config": string(cfg)})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSiteDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	name := r.PathValue("name")
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		// Sites stay as rows (events reference them); deleting removes the configuration from future bundles.
		tag, err := tx.Exec(r.Context(), `UPDATE sites SET config = NULL, status = 'deleted', updated_at = now(), updated_by = $2 WHERE name = $1 AND config IS NOT NULL`,
			name, sess.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusNotFound, "site not found")
		}
		return s.record(r.Context(), tx, sess, "site.delete", "site", name, nil)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- publication ----

func (s *Server) readRules() (map[string][]byte, error) {
	rules := map[string][]byte{}
	if s.RulesDir == "" {
		return rules, nil
	}
	entries, err := os.ReadDir(s.RulesDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".conf" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.RulesDir, e.Name()))
		if err != nil {
			return nil, err
		}
		rules[e.Name()] = b
	}
	return rules, nil
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if s.SigningKey == nil {
		writeErr(w, http.StatusServiceUnavailable, "publishing is not configured (no signing key)")
		return
	}
	s.pubMu.Lock() // one publication at a time per API instance
	defer s.pubMu.Unlock()
	var res publication
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var err error
		if res, err = s.publishBundle(r.Context(), tx, sess.OrgID, sess.UserID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "bundle.publish", "bundle", res.Version, map[string]any{"sites": res.Sites, "generated_rules": res.Generated})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": res.Version, "sites": res.Sites, "generated_rules": res.Generated})
}

type publication struct {
	Version   string
	Sites     int
	Generated int
}

// publishBundle builds and signs a bundle with every site of the node and the effective version of
// every approved generated rule (ADR-0013), inside tx (app.org_id = orgID, the publishing
// organization). userID is empty for system publications (automatic rollback). The caller holds
// pubMu and writes the audit record.
func (s *Server) publishBundle(ctx context.Context, tx pgx.Tx, orgID, userID string) (publication, error) {
	var res publication
	if s.SigningKey == nil {
		return res, errf(http.StatusServiceUnavailable, "publishing is not configured (no signing key)")
	}
	// This organization's saved configurations become its published ones (deleted sites drop out);
	// every other organization keeps what it last published, never its unpublished drafts (ADR-0015).
	if _, err := tx.Exec(ctx, `UPDATE sites SET published_config = config, published_at = now()
		WHERE config IS DISTINCT FROM published_config OR published_at IS NULL`); err != nil {
		return res, err
	}
	type pubSite struct {
		Org    string
		Config json.RawMessage
		OrgMax *int
		Pool   string
	}
	rows, err := tx.Query(ctx, `SELECT org_id::text, config, org_max_inspections, node_pool FROM node_site_configs()`)
	if err != nil {
		return res, err
	}
	configs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pubSite])
	if err != nil {
		return res, err
	}
	if len(configs) == 0 {
		return res, errf(http.StatusConflict, "no sites to publish")
	}
	// One bundle per node pool (ADR-0021): an organization in a dedicated pool reaches only that
	// pool's nodes. A pool with nodes but no organization gets a bundle without sites, so an
	// organization that left it is removed from its nodes.
	byPool := map[string][]sitecfg.Site{SharedPool: nil}
	poolOf := map[string]string{}
	sites := make([]sitecfg.Site, 0, len(configs))
	for _, c := range configs {
		var st sitecfg.Site
		if err := json.Unmarshal(c.Config, &st); err != nil {
			return res, err
		}
		st.Org = c.Org // from the database: scopes the organization's intel entries to its sites
		st.OrgMaxInspect = 0
		if c.OrgMax != nil { // the organization's share of the node, set by the platform (L-050)
			st.OrgMaxInspect = *c.OrgMax
		}
		sites = append(sites, st)
		byPool[c.Pool] = append(byPool[c.Pool], st)
		poolOf[st.Name] = c.Pool
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT pool FROM waf_nodes WHERE disabled_at IS NULL`)
	if err != nil {
		return res, err
	}
	nodePools, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return res, err
	}
	for _, p := range nodePools {
		if _, ok := byPool[p]; !ok {
			byPool[p] = nil
		}
	}
	// Every site together, for the publication record and the node-wide checks (host names).
	raw, err := publish.MarshalConfig(s.ACME, s.TrustedProxies, sites)
	if err != nil {
		return res, err
	}
	if _, err := sitecfg.Parse(raw); err != nil {
		return res, errf(http.StatusUnprocessableEntity, "bundle not built: %s", err.Error())
	}
	rules, err := s.readRules()
	if err != nil {
		return res, err
	}
	rows, err = tx.Query(ctx, `SELECT version_id, site_name, seclang_id, version, kind, seclang, mode FROM node_generated_rules($1)`, orgID)
	if err != nil {
		return res, err
	}
	generated := map[string][]publish.GeneratedRule{}
	var versionIDs []int64
	nGenerated := 0
	for rows.Next() {
		var g publish.GeneratedRule
		var vid int64
		if err := rows.Scan(&vid, &g.Site, &g.ID, &g.Version, &g.Kind, &g.SecLang, &g.Mode); err != nil {
			return res, err
		}
		p, ok := poolOf[g.Site]
		if !ok {
			continue // the site is not published
		}
		generated[p] = append(generated[p], g)
		versionIDs = append(versionIDs, vid)
		nGenerated++
	}
	if err := rows.Err(); err != nil {
		return res, err
	}
	for _, d := range []string{"inbox", "staging"} {
		if err := os.MkdirAll(filepath.Join(s.BundlesDir, d), 0o755); err != nil {
			return res, err
		}
	}
	// Versions have one-second resolution: a second publication in the same second (an approval
	// followed by a rollback) takes the next free sequence number instead of colliding.
	now, seq := s.now(), 0
	for ; seq < 999; seq++ {
		v := bundle.NewVersion(now, seq)
		_, e1 := os.Stat(filepath.Join(s.BundlesDir, "inbox", v))
		_, e2 := os.Stat(filepath.Join(s.BundlesDir, "releases", v))
		_, e3 := os.Stat(filepath.Join(s.BundlesDir, "staging", v))
		_, e4 := os.Stat(filepath.Join(s.archiveDir("bundles"), v+".tar.gz"))
		if errors.Is(e1, os.ErrNotExist) && errors.Is(e2, os.ErrNotExist) && errors.Is(e3, os.ErrNotExist) && errors.Is(e4, os.ErrNotExist) {
			break
		}
	}
	pools := make([]string, 0, len(byPool))
	counts := map[string]int{}
	for p, list := range byPool {
		pools = append(pools, p)
		counts[p] = len(list)
	}
	slices.Sort(pools)
	for _, p := range pools {
		poolRaw, err := publish.MarshalConfig(s.ACME, s.TrustedProxies, byPool[p])
		if err != nil {
			return res, err
		}
		out := filepath.Join(s.BundlesDir, "staging")
		if p != SharedPool {
			out = filepath.Join(out, "pool-"+p)
			if err := os.MkdirAll(out, 0o755); err != nil {
				return res, err
			}
		}
		v, err := publish.Build(publish.Input{SitesJSON: poolRaw, Rules: rules, Generated: generated[p], ACMECARoot: s.ACMECARoot, Key: s.SigningKey,
			OutDir: out, ReleasesDir: filepath.Join(s.BundlesDir, "releases"), Now: now, Seq: seq, AllowEmpty: true})
		if err != nil {
			return res, errf(http.StatusUnprocessableEntity, "bundle not built (pool %s): %s", p, err.Error())
		}
		res.Version = v
		// Nodes that pull (ADR-0015) download this signed archive; the agent verifies it again.
		staged := filepath.Join(out, v)
		if err := archiveBundle(staged, s.poolArchiveDir(p), v); err != nil {
			return res, err
		}
		if p != SharedPool || s.ControlOnly {
			// Only the shared pool has a local agent, and none on a control-only host (ADR-0020).
			if err := os.RemoveAll(staged); err != nil {
				return res, err
			}
		} else if err := os.Rename(staged, filepath.Join(s.BundlesDir, "inbox", v)); err != nil {
			// Only now does the local agent see it (an atomic rename on the same volume).
			return res, err
		}
	}
	poolsJSON, err := json.Marshal(counts)
	if err != nil {
		return res, err
	}
	res.Sites, res.Generated = len(sites), nGenerated
	var createdBy *string
	if userID != "" {
		createdBy = &userID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bundle_publications (org_id, version, created_by, site_count, sites, pools) VALUES ($1,$2,$3,$4,$5,$6)`,
		orgID, res.Version, createdBy, res.Sites, raw, poolsJSON); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `SELECT note_rule_deployments($1, $2)`, res.Version, versionIDs); err != nil {
		return res, err
	}
	return res, nil
}

func (s *Server) bundleState() map[string]any {
	b, err := os.ReadFile(filepath.Join(s.BundlesDir, "state.json"))
	if err != nil {
		return map[string]any{"available": false}
	}
	var st struct {
		Current  string `json:"current"`
		LastGood string `json:"last_good"`
		History  []struct {
			Time    time.Time `json:"time"`
			Version string    `json:"version"`
			Action  string    `json:"action"`
			Reason  string    `json:"reason"`
		} `json:"history"`
	}
	if json.Unmarshal(b, &st) != nil {
		return map[string]any{"available": false}
	}
	if len(st.History) > 15 {
		st.History = st.History[len(st.History)-15:]
	}
	slices.Reverse(st.History)
	return map[string]any{"available": true, "current": st.Current, "last_good": st.LastGood, "history": st.History}
}

func (s *Server) handleBundleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.bundleState())
}

// ---- users ----

type userRow struct {
	ID         string     `json:"id"`
	Email      string     `json:"email"`
	Name       string     `json:"display_name"`
	Status     string     `json:"status"`
	MFA        bool       `json:"mfa_enrolled"`
	MustChange bool       `json:"must_change_password"`
	LastLogin  *time.Time `json:"last_login_at"`
	Roles      []string   `json:"roles"`
}

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var users []userRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT u.id::text, u.email, u.display_name, u.status, u.mfa_enabled, u.must_change_password, u.last_login_at,
			coalesce(array_agg(ur.role ORDER BY ur.role) FILTER (WHERE ur.role IS NOT NULL), '{}')
			FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id GROUP BY u.id ORDER BY u.email`)
		if err != nil {
			return err
		}
		users, err = pgx.CollectRows(rows, pgx.RowToStructByPos[userRow])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

var emailRE = regexp.MustCompile(`^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$`)

func validRoles(roles []string) bool {
	if len(roles) == 0 {
		return false
	}
	for _, r := range roles {
		if !slices.Contains(Roles, r) {
			return false
		}
	}
	return true
}

// platformRoleAllowed: the platform role exists only in the provider organization (the database
// refuses it elsewhere too).
func (s *Server) platformRoleAllowed(ctx context.Context, org string, roles []string) bool {
	if !slices.Contains(roles, "platform") {
		return true
	}
	var provider bool
	return s.Pool.QueryRow(ctx, `SELECT provider FROM organizations WHERE id = $1`, org).Scan(&provider) == nil && provider
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		Email       string   `json:"email"`
		DisplayName string   `json:"display_name"`
		Roles       []string `json:"roles"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !emailRE.MatchString(email) || len(email) > 254 || !validRoles(req.Roles) || len(req.DisplayName) > 120 ||
		!s.platformRoleAllowed(r.Context(), sess.OrgID, req.Roles) {
		writeErr(w, http.StatusBadRequest, "invalid email, display name or roles")
		return
	}
	// A temporary password is generated server-side, shown once, and must be changed at first login.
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
	var id string
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, display_name, password_hash) VALUES ($1,$2,$3,$4)
			ON CONFLICT DO NOTHING RETURNING id::text`, sess.OrgID, email, req.DisplayName, hash).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "a user with this email already exists")
		}
		if err != nil {
			return err
		}
		for _, role := range req.Roles {
			if _, err := tx.Exec(r.Context(), `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2,$3)`, sess.OrgID, id, role); err != nil {
				return err
			}
		}
		return s.record(r.Context(), tx, sess, "user.create", "user", id, map[string]any{"email": email, "roles": strings.Join(req.Roles, ",")})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "temporary_password": temp})
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Roles  []string `json:"roles"`
		Status string   `json:"status"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !validRoles(req.Roles) || (req.Status != "active" && req.Status != "disabled") || !s.platformRoleAllowed(r.Context(), sess.OrgID, req.Roles) {
		writeErr(w, http.StatusBadRequest, "invalid roles or status")
		return
	}
	if id == sess.UserID && (req.Status != "active" || !slices.Contains(req.Roles, "admin")) {
		writeErr(w, http.StatusBadRequest, "you cannot remove your own admin role or disable yourself")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE users SET status = $2 WHERE id::text = $1`, id, req.Status)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusNotFound, "user not found")
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM user_roles WHERE user_id::text = $1`, id); err != nil {
			return err
		}
		for _, role := range req.Roles {
			if _, err := tx.Exec(r.Context(), `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2::uuid,$3)`, sess.OrgID, id, role); err != nil {
				return err
			}
		}
		if req.Status == "disabled" {
			if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $2 WHERE user_id::text = $1 AND revoked_at IS NULL`, id, s.now()); err != nil {
				return err
			}
		}
		return s.record(r.Context(), tx, sess, "user.update", "user", id, map[string]any{"roles": strings.Join(req.Roles, ","), "status": req.Status})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- audit ----

type auditRow struct {
	ID         int64           `json:"id"`
	TS         time.Time       `json:"ts"`
	ActorType  string          `json:"actor_type"`
	ActorEmail string          `json:"actor_email"`
	Action     string          `json:"action"`
	ObjectType string          `json:"object_type"`
	ObjectID   string          `json:"object_id"`
	Detail     json.RawMessage `json:"detail"`
	IP         string          `json:"ip"`
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	before := int64(1 << 62)
	if v, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && v > 0 {
		before = v
	}
	var rows []auditRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		res, err := tx.Query(r.Context(), `SELECT id, ts, actor_type, actor_email, action, object_type, object_id, detail, coalesce(host(ip), '')
			FROM audit_log WHERE id < $1 ORDER BY id DESC LIMIT 200`, before)
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(res, pgx.RowToStructByPos[auditRow])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": rows})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var res audit.Result
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var verr error
		res, verr = audit.Verify(r.Context(), tx, sess.OrgID)
		if verr != nil && !errors.Is(verr, audit.ErrBroken) {
			return verr
		}
		return s.record(r.Context(), tx, sess, "audit.verify", "audit_log", "", map[string]any{"ok": res.OK, "records": res.Records})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
