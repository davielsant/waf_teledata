package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/controlplane/intel"
	"github.com/davielsant/waf_teledata/controlplane/response"
)

// Controlled automatic response (Phase 7, ADR-0014). The engine runs in the API (it already holds
// the intel publication); decisions come from response.Plan, blocks are indicators of the built-in
// source "auto-response" with their own expiry, shipped in the next signed intel snapshot.

const responseSource = "auto-response"

func loadResponseSettings(ctx context.Context, tx pgx.Tx) (response.Settings, error) {
	st := response.Defaults()
	err := tx.QueryRow(ctx, `SELECT mode, block_minutes, max_blocks_per_hour, attack_events, escalate_after, protected_ranges FROM response_settings`).
		Scan(&st.Mode, &st.BlockMinutes, &st.MaxBlocksPerHour, &st.AttackEvents, &st.EscalateAfter, &st.Protected)
	if errors.Is(err, pgx.ErrNoRows) {
		return response.Defaults(), nil
	}
	if st.Protected == nil {
		st.Protected = []netip.Prefix{}
	}
	return st, err
}

// allowedRanges are never blocked automatically: built-in protected ranges, the node's trusted
// proxies (blocking a CDN would block everyone behind it) and active allow entries.
func (s *Server) allowedRanges(ctx context.Context, tx pgx.Tx, now time.Time) ([]netip.Prefix, error) {
	out := append([]netip.Prefix{}, intel.Protected...)
	for _, p := range s.TrustedProxies {
		if q, err := netip.ParsePrefix(p); err == nil {
			out = append(out, q.Masked())
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	// The nodes' own agents send a canary attack after every apply (their probes): never block them.
	for _, src := range append(s.nodeProbeSources(ctx), s.probeSource()) {
		if a, err := netip.ParseAddr(src); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	rows, err := tx.Query(ctx, `SELECT ti.cidr FROM threat_indicators ti JOIN intel_sources src ON src.id = ti.source_id
		WHERE src.kind = 'allow' AND src.enabled AND ti.expires_at > $1`, now)
	if err != nil {
		return nil, err
	}
	allows, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	return append(out, allows...), err
}

func addrCounts(ctx context.Context, tx pgx.Tx, q string, args ...any) (map[netip.Addr]int, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[netip.Addr]int{}
	for rows.Next() {
		var ip string
		var n int
		if err := rows.Scan(&ip, &n); err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			out[a.Unmap()] = n
		}
	}
	return out, rows.Err()
}

func prefixes(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]netip.Prefix, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
}

// probeSource is the address of the node's waf-agent probes, from the agent's state.json.
func (s *Server) probeSource() string {
	b, err := os.ReadFile(filepath.Join(s.BundlesDir, "state.json"))
	if err != nil {
		return ""
	}
	var st struct {
		ProbeSource string `json:"probe_source"`
	}
	if json.Unmarshal(b, &st) != nil {
		return ""
	}
	return st.ProbeSource
}

// enforceBlock writes the indicator of an active action.
func enforceBlock(ctx context.Context, tx pgx.Tx, org string, id int64, p netip.Prefix, now, expires time.Time, trigger string) error {
	// The block belongs to the organization whose events triggered it: it applies to its sites only.
	_, err := tx.Exec(ctx, `INSERT INTO threat_indicators (source_id, cidr, first_seen, last_seen, expires_at, note, org_id)
		SELECT id, $2::cidr, $3, $3, $4, $5, $6 FROM intel_sources WHERE name = $1
		ON CONFLICT (source_id, cidr, (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid)))
		DO UPDATE SET last_seen = $3, expires_at = greatest(threat_indicators.expires_at, $4), note = $5`,
		responseSource, p.String(), now, expires, fmt.Sprintf("response action %d (%s)", id, trigger), org)
	return err
}

// respondOrg evaluates one organization: expires finished blocks, plans and records actions.
// It returns the number of new active blocks.
func (s *Server) respondOrg(ctx context.Context, org string) (int, error) {
	now := s.now()
	active := 0
	err := s.withOrg(ctx, org, func(tx pgx.Tx) error {
		// One evaluation per organization at a time (the minute loop and "Evaluate now" may meet).
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('response:' || $1))`, org); err != nil {
			return err
		}
		st, err := loadResponseSettings(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE response_actions SET state = 'expired' WHERE state = 'active' AND expires_at <= $1`, now); err != nil {
			return err
		}
		if st.Mode == response.ModeOff {
			return nil
		}
		in := response.Input{Settings: st, Now: now}
		if in.Attacks, err = addrCounts(ctx, tx, `SELECT host(src_ip), count(*)::int FROM security_events
			WHERE ts > $1 AND engine IN ('On', 'DetectionOnly') AND category <> '' AND src_ip IS NOT NULL
			GROUP BY src_ip HAVING count(*) >= $2`, now.Add(-10*time.Minute), st.AttackEvents); err != nil {
			return err
		}
		if in.BruteForce, err = addrCounts(ctx, tx, `SELECT host(src_ip), count(*)::int FROM security_events
			WHERE ts > $1 AND category = 'brute-force' AND src_ip IS NOT NULL GROUP BY src_ip HAVING count(*) >= $2`,
			now.Add(-time.Hour), response.BruteForceRepet); err != nil {
			return err
		}
		if len(in.Attacks) == 0 && len(in.BruteForce) == 0 {
			return nil
		}
		// Any active blocking indicator (feeds, manual, automatic) already covers its addresses.
		if in.Active, err = prefixes(ctx, tx, `SELECT ti.cidr FROM threat_indicators ti JOIN intel_sources src ON src.id = ti.source_id
			WHERE src.kind <> 'allow' AND src.enabled AND src.reliability >= $2 AND ti.expires_at > $1`, now, intel.BlockThreshold); err != nil {
			return err
		}
		if in.ActiveAuto, err = prefixes(ctx, tx, `SELECT cidr FROM response_actions WHERE state = 'active' AND expires_at > $1`, now); err != nil {
			return err
		}
		// Not proposed again for a block period: what is waiting, what a person rejected or revoked,
		// and, in monitor mode only, what was already recorded (switching to enforce must enforce).
		if in.Recent, err = prefixes(ctx, tx, `SELECT cidr FROM response_actions WHERE (state IN ('pending', 'rejected') AND created_at > $1)
			OR (state = 'monitor' AND $2 AND created_at > $1) OR (state = 'revoked' AND revoked_at > $1)`,
			now.Add(-time.Duration(st.BlockMinutes)*time.Minute), st.Mode == response.ModeMonitor); err != nil {
			return err
		}
		if in.Allowed, err = s.allowedRanges(ctx, tx, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM response_actions WHERE decided_by IS NULL AND state IN ('active', 'expired', 'revoked')
			AND created_at > $1`, now.Add(-time.Hour)).Scan(&in.AutoLastHour); err != nil {
			return err
		}
		for _, d := range response.Plan(in) {
			if err := response.CheckPrefix(d.Prefix); err != nil { // the database CHECK is the last line
				return err
			}
			var id int64
			if err := tx.QueryRow(ctx, `INSERT INTO response_actions (org_id, trigger, cidr, state, reason, evidence, created_at, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, org, d.Trigger, d.Prefix.String(), d.State, d.Reason, d.Evidence, now, d.Expires).Scan(&id); err != nil {
				return err
			}
			action := "response.propose"
			if d.State == response.StateActive {
				if err := enforceBlock(ctx, tx, org, id, d.Prefix, now, d.Expires, d.Trigger); err != nil {
					return err
				}
				action = "response.block"
				active++
			}
			if err := audit.Append(ctx, tx, audit.Record{OrgID: org, ActorType: "system", ActorEmail: "response-engine", Action: action,
				ObjectType: "response_action", ObjectID: strconv.FormatInt(id, 10),
				Detail: map[string]any{"cidr": d.Prefix.String(), "trigger": d.Trigger, "state": d.State, "reason": d.Reason, "expires_at": d.Expires.UTC()}}); err != nil {
				return err
			}
		}
		return nil
	})
	return active, err
}

// RunResponse evaluates every organization and publishes the intel snapshot when blocks were added.
func (s *Server) RunResponse(ctx context.Context) (int, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text FROM organizations WHERE status = 'active' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, org := range orgs {
		n, err := s.respondOrg(ctx, org)
		total += n
		if err != nil {
			errs = append(errs, fmt.Errorf("org %s: %w", org, err))
		}
	}
	if total > 0 {
		if _, err := s.PublishIntel(ctx, false); err != nil {
			errs = append(errs, fmt.Errorf("publish intel: %w", err))
		}
	}
	return total, errors.Join(errs...)
}

// RunResponseEngine calls RunResponse every interval until ctx ends.
func (s *Server) RunResponseEngine(ctx context.Context, interval time.Duration) {
	for {
		if n, err := s.RunResponse(ctx); err != nil {
			s.Logger.Error("response engine", "err", err)
		} else if n > 0 {
			s.Logger.Warn("automatic blocks enforced", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// ---- handlers ----

type responseAction struct {
	ID        int64          `json:"id"`
	Trigger   string         `json:"trigger"`
	CIDR      netip.Prefix   `json:"cidr"`
	State     string         `json:"state"`
	Reason    string         `json:"reason"`
	Evidence  map[string]any `json:"evidence"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt time.Time      `json:"expires_at"`
	DecidedBy *string        `json:"decided_by"`
	RevokedBy *string        `json:"revoked_by"`
}

func (s *Server) handleResponseStatus(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var st response.Settings
	var actions []responseAction
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var err error
		if st, err = loadResponseSettings(r.Context(), tx); err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), `SELECT a.id, a.trigger, a.cidr, CASE WHEN a.state = 'active' AND a.expires_at <= $1 THEN 'expired' ELSE a.state END,
			a.reason, a.evidence, a.created_at, a.expires_at, (SELECT email FROM users WHERE id = a.decided_by), (SELECT email FROM users WHERE id = a.revoked_by)
			FROM response_actions a ORDER BY a.id DESC LIMIT 200`, s.now())
		if err != nil {
			return err
		}
		actions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[responseAction])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if actions == nil {
		actions = []responseAction{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": st, "actions": actions,
		"limits": map[string]any{"max_prefix_v4": response.MaxPrefixV4, "max_prefix_v6": response.MaxPrefixV6, "max_block_minutes": int(response.MaxBlock.Minutes())}})
}

func (s *Server) handleResponseSettings(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		response.Settings
		Protected []string `json:"protected_ranges"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	st := req.Settings
	st.Protected = []netip.Prefix{}
	for _, p := range req.Protected {
		q, err := intel.ParsePrefix(strings.TrimSpace(p))
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "protected_ranges: "+err.Error())
			return
		}
		st.Protected = append(st.Protected, q)
	}
	if err := st.Validate(); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		before, err := loadResponseSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO response_settings (org_id, mode, block_minutes, max_blocks_per_hour, attack_events, escalate_after, protected_ranges, updated_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (org_id) DO UPDATE SET mode = $2, block_minutes = $3, max_blocks_per_hour = $4, attack_events = $5,
			escalate_after = $6, protected_ranges = $7, updated_by = $8, updated_at = now()`,
			sess.OrgID, st.Mode, st.BlockMinutes, st.MaxBlocksPerHour, st.AttackEvents, st.EscalateAfter, st.Protected, sess.UserID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "response.settings.update", "response_settings", sess.OrgID, map[string]any{"before": before, "after": st})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleResponseRun(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	n, err := s.respondOrg(r.Context(), sess.OrgID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var snap IntelResult
	if n > 0 {
		if snap, err = s.PublishIntel(r.Context(), false); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		return s.record(r.Context(), tx, sess, "response.run", "response", sess.OrgID, map[string]any{"blocks": n})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocks": n, "snapshot": snap.Version})
}

// handleResponseDecision approves or rejects a pending action, or revokes an active one. Approval
// re-checks the hard limits (prefix width, protected ranges); the hourly limit is what a person
// overrides by approving.
func (s *Server) handleResponseDecision(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	verb := r.PathValue("verb")
	if verb != "approve" && verb != "reject" && verb != "revoke" {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if !reasonRE.MatchString(req.Reason) {
		writeErr(w, http.StatusBadRequest, "a reason of 3-500 characters is required")
		return
	}
	now := s.now()
	publish := false
	var state string
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var cur, trigger string
		var p netip.Prefix
		var created, expires time.Time
		err := tx.QueryRow(r.Context(), `SELECT state, trigger, cidr, created_at, expires_at FROM response_actions WHERE id = $1 FOR UPDATE`, id).
			Scan(&cur, &trigger, &p, &created, &expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "action not found")
		}
		if err != nil {
			return err
		}
		switch verb {
		case "approve", "reject":
			if cur != response.StatePending {
				return errf(http.StatusConflict, "action is %s: only pending actions can be approved or rejected", cur)
			}
		case "revoke":
			if cur != response.StateActive || !expires.After(now) {
				return errf(http.StatusConflict, "only active actions can be revoked")
			}
		}
		switch verb {
		case "reject":
			state = "rejected"
			_, err = tx.Exec(r.Context(), `UPDATE response_actions SET state = 'rejected', decided_by = $2, decided_at = $3 WHERE id = $1`, id, sess.UserID, now)
		case "revoke":
			state = "revoked"
			if _, err = tx.Exec(r.Context(), `UPDATE response_actions SET state = 'revoked', revoked_by = $2, revoked_at = $3 WHERE id = $1`, id, sess.UserID, now); err != nil {
				return err
			}
			// The indicator ends now unless another active action still needs the same prefix.
			_, err = tx.Exec(r.Context(), `UPDATE threat_indicators SET expires_at = $3 FROM intel_sources src
				WHERE src.id = threat_indicators.source_id AND src.name = $1 AND threat_indicators.cidr = $2::cidr
				AND NOT EXISTS (SELECT 1 FROM response_actions a WHERE a.state = 'active' AND a.cidr = $2::cidr AND a.expires_at > $3)`,
				responseSource, p.String(), now)
			publish = true
		case "approve":
			if now.Sub(created) > time.Hour {
				return errf(http.StatusConflict, "pending action is older than an hour: wait for the engine to propose it again")
			}
			if err := response.CheckPrefix(p); err != nil {
				return errf(http.StatusUnprocessableEntity, "%s", err.Error())
			}
			st, err := loadResponseSettings(r.Context(), tx)
			if err != nil {
				return err
			}
			allowed, err := s.allowedRanges(r.Context(), tx, now)
			if err != nil {
				return err
			}
			for _, q := range append(allowed, st.Protected...) {
				if q.Overlaps(p) {
					return errf(http.StatusUnprocessableEntity, "%s overlaps the protected range %s", p, q)
				}
			}
			exp := now.Add(min(time.Duration(st.BlockMinutes)*time.Minute, response.MaxBlock))
			if exp.After(created.Add(response.MaxBlock)) {
				exp = created.Add(response.MaxBlock)
			}
			state = "active"
			if _, err := tx.Exec(r.Context(), `UPDATE response_actions SET state = 'active', expires_at = $4, decided_by = $2, decided_at = $3 WHERE id = $1`,
				id, sess.UserID, now, exp); err != nil {
				return err
			}
			err = enforceBlock(r.Context(), tx, sess.OrgID, id, p, now, exp, trigger)
			publish = true
		}
		if err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "response.action."+verb, "response_action", strconv.FormatInt(id, 10),
			map[string]any{"cidr": p.String(), "reason": req.Reason})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var snap IntelResult
	if publish {
		if snap, err = s.PublishIntel(r.Context(), false); err != nil {
			s.Logger.Error("intel snapshot not published after response decision", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "snapshot": snap.Version})
}
