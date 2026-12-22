package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/dataplane/rulelint"
)

// Shadow stage, promotion and monitoring of generated rules from the events real traffic produces
// (ADR-0019). Nothing here stores request content: it reads the redacted events that already exist.

// maxObserved bounds the events read for one rule's observation.
const maxObserved = 5000

// observation is what real traffic says about a rule version since it was shadowed or enforced.
type observation struct {
	Mode      string    `json:"mode"`
	Since     time.Time `json:"since"`
	Events    int       `json:"events"`    // events examined
	Truncated bool      `json:"truncated"` // more than maxObserved events: figures cover the newest ones
	// Virtual patch: requests it matched and from how many sources; in shadow, the matched requests
	// nothing else refused (what enforcing it would add) and how many of those came from sources
	// not flagged elsewhere (possible false positives).
	Matches        int `json:"matches,omitempty"`
	Added          int `json:"added,omitempty"`
	AddedUnflagged int `json:"added_unflagged,omitempty"`
	// Exclusion: requests in which the removed rules matched the target, how many of those were
	// refused only because of them (what it unblocks), and attack-like requests at the target:
	// another detection rule matched the same target, or the source was flagged by reputation, bot
	// or behaviour events.
	Hits          int `json:"hits,omitempty"`
	Unblocked     int `json:"unblocked,omitempty"`
	AttackLike    int `json:"attack_like,omitempty"`
	AttackSources int `json:"attack_sources,omitempty"`
	Sources       int `json:"sources"`
}

type effectiveVersion struct {
	ID         int64
	RuleID     int64
	Site       string
	SecLangID  int
	Kind       string
	Version    int
	SecLang    string
	Mode       string
	CreatedAt  time.Time
	EnforcedAt *time.Time
}

func (v effectiveVersion) since() time.Time {
	if v.Mode == "enforce" && v.EnforcedAt != nil {
		return *v.EnforcedAt
	}
	return v.CreatedAt
}

const effectiveQuery = `SELECT v.id, r.id, r.site_name, r.seclang_id, r.kind, v.version, v.seclang, v.mode, v.created_at, v.enforced_at
	FROM rules r JOIN LATERAL (SELECT * FROM rule_versions WHERE rule_id = r.id AND state = 'approved' ORDER BY version DESC LIMIT 1) v ON true`

func scanEffective(row pgx.CollectableRow) (effectiveVersion, error) {
	var v effectiveVersion
	err := row.Scan(&v.ID, &v.RuleID, &v.Site, &v.SecLangID, &v.Kind, &v.Version, &v.SecLang, &v.Mode, &v.CreatedAt, &v.EnforcedAt)
	return v, err
}

// flaggedAmong returns which of srcs had reputation, bot or behaviour events since then, or (with
// refusals) any WAF refusal that did not involve the rule itself.
func flaggedAmong(ctx context.Context, tx pgx.Tx, srcs map[string]bool, since time.Time, refusals bool, ruleID int) (map[string]bool, error) {
	out := map[string]bool{}
	if len(srcs) == 0 {
		return out, nil
	}
	list := make([]string, 0, len(srcs))
	for s := range srcs {
		list = append(list, s)
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT host(src_ip) FROM security_events
		WHERE ts >= $1 AND host(src_ip) = ANY($2)
		  AND (engine NOT IN ('On', 'DetectionOnly') OR ($3 AND status_source = 'waf' AND NOT $4 = ANY(rule_ids)))`,
		since, list, refusals, ruleID)
	if err != nil {
		return nil, err
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, ip := range ips {
		out[ip] = true
	}
	return out, err
}

// observe reads the events of the version's site since it was shadowed or enforced.
func observe(ctx context.Context, tx pgx.Tx, v effectiveVersion) (observation, error) {
	o := observation{Mode: v.Mode, Since: v.since()}
	inf, err := rulelint.Inspect(v.Kind, v.SecLang, v.SecLangID)
	if err != nil {
		return o, err
	}
	if v.Kind == rulelint.KindVirtualPatch {
		return o, observePatch(ctx, tx, v, &o)
	}
	return o, observeExclusion(ctx, tx, v, inf, &o)
}

func observePatch(ctx context.Context, tx pgx.Tx, v effectiveVersion, o *observation) error {
	rows, err := tx.Query(ctx, `SELECT coalesce(host(src_ip), ''), coalesce(status_source, ''), action FROM security_events
		WHERE site_name = $1 AND ts >= $2 AND $3 = ANY(rule_ids) ORDER BY ts DESC LIMIT $4`, v.Site, o.Since, v.SecLangID, maxObserved+1)
	if err != nil {
		return err
	}
	srcs, added := map[string]bool{}, map[string]int{}
	for rows.Next() {
		var ip, source, action string
		if err := rows.Scan(&ip, &source, &action); err != nil {
			return err
		}
		if o.Events++; o.Events > maxObserved {
			o.Truncated, o.Events = true, maxObserved
			break
		}
		o.Matches++
		srcs[ip] = true
		if v.Mode == "shadow" && action == "detected" && source != "waf" {
			o.Added++
			added[ip]++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	o.Sources = len(srcs)
	if o.Added > 0 {
		in := map[string]bool{}
		for ip := range added {
			in[ip] = true
		}
		flagged, err := flaggedAmong(ctx, tx, in, o.Since, true, v.SecLangID)
		if err != nil {
			return err
		}
		for ip, n := range added {
			if !flagged[ip] {
				o.AddedUnflagged += n
			}
		}
	}
	return nil
}

// likePrefix escapes a path for LIKE ... ESCAPE '\'.
func likePrefix(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(p) + "%"
}

func observeExclusion(ctx context.Context, tx pgx.Tx, v effectiveVersion, inf rulelint.Info, o *observation) error {
	rows, err := tx.Query(ctx, `SELECT coalesce(host(src_ip), ''), uri, action, coalesce(detail->'rules', '[]'::jsonb) FROM security_events
		WHERE site_name = $1 AND ts >= $2 AND engine IN ('On', 'DetectionOnly') AND uri LIKE $3 ESCAPE '\'
		ORDER BY ts DESC LIMIT $4`, v.Site, o.Since, likePrefix(inf.Scope), maxObserved+1)
	if err != nil {
		return err
	}
	type rule struct {
		ID   int    `json:"id"`
		Data string `json:"data"`
	}
	hitSrcs, attackSrcs := map[string]bool{}, map[string]bool{}
	hitOnly := map[string]int{} // hits that were not attack-like by their own rules, per source
	for rows.Next() {
		var ip, uri, action string
		var raw []byte
		if err := rows.Scan(&ip, &uri, &action, &raw); err != nil {
			return err
		}
		if o.Events++; o.Events > maxObserved {
			o.Truncated, o.Events = true, maxObserved
			break
		}
		path, _, _ := strings.Cut(uri, "?")
		var rules []rule
		if !inf.InScope(path) || json.Unmarshal(raw, &rules) != nil {
			continue
		}
		hit, other, others := false, false, 0
		for _, r := range rules {
			if r.ID < rulelint.DetectionMin || r.ID > rulelint.DetectionMax {
				continue
			}
			coll, name, _, ok := rulelint.MatchedData(r.Data)
			onTarget := ok && rulelint.MatchTarget(coll, name) == inf.Target
			removed := slices.Contains(inf.Removes, r.ID)
			switch {
			case onTarget && removed:
				hit = true
			case onTarget:
				other = true
			default:
				others++
			}
		}
		if other {
			o.AttackLike++
			attackSrcs[ip] = true
		}
		if !hit {
			continue
		}
		o.Hits++
		hitSrcs[ip] = true
		if action == "blocked" && !other && others == 0 {
			o.Unblocked++
		}
		if !other {
			hitOnly[ip]++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Requests at the target from sources flagged by reputation, bot or behaviour events.
	flagged, err := flaggedAmong(ctx, tx, hitSrcs, o.Since, false, v.SecLangID)
	if err != nil {
		return err
	}
	for ip, n := range hitOnly {
		if flagged[ip] {
			o.AttackLike += n
			attackSrcs[ip] = true
		}
	}
	o.Sources, o.AttackSources = len(hitSrcs), len(attackSrcs)
	return nil
}

// handleRulePromote ends a rule's shadow stage: its effective version is enforced and published.
// A person decides, with a reason, after looking at the shadow figures (ADR-0019).
func (s *Server) handleRulePromote(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !allowed(sess.Roles, PermPublish) { // promotion publishes
		writeErr(w, http.StatusForbidden, "forbidden")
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
	if s.SigningKey == nil {
		writeErr(w, http.StatusServiceUnavailable, "publishing is not configured (no signing key)")
		return
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	var v effectiveVersion
	var pub publication
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), effectiveQuery+` WHERE r.id = $1`, id)
		if err != nil {
			return err
		}
		v, err = pgx.CollectExactlyOneRow(rows, scanEffective)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "rule has no active version")
		}
		if err != nil {
			return err
		}
		if v.Mode != "shadow" {
			return errf(http.StatusConflict, "version %d is already enforced", v.Version)
		}
		obs, err := observe(r.Context(), tx, v)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE rule_versions SET mode = 'enforce', enforced_at = now(), promoted_by = $2 WHERE id = $1`,
			v.ID, sess.UserID); err != nil {
			return err
		}
		if pub, err = s.publishBundle(r.Context(), tx, sess.OrgID, sess.UserID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "learning.rule.promote", "rule", strconv.FormatInt(id, 10),
			map[string]any{"version": v.Version, "reason": req.Reason, "bundle": pub.Version, "shadow": obs})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": v.Version, "mode": "enforce", "bundle": pub.Version})
}

// watchExclusions retires enforced exclusions at whose target at least threshold distinct sources
// sent attack-like requests since enforcement (ADR-0019 §3), then publishes. Retiring an exclusion
// gives CRS the whole target again: the fail-safe direction, so traffic may decide it.
func (s *Server) watchExclusions(ctx context.Context, tx pgx.Tx, org string, threshold int) (int, error) {
	rows, err := tx.Query(ctx, effectiveQuery+` WHERE r.kind = 'exclusion' AND v.mode = 'enforce' ORDER BY r.id`)
	if err != nil {
		return 0, err
	}
	list, err := pgx.CollectRows(rows, scanEffective)
	if err != nil {
		return 0, err
	}
	retired := 0
	for _, v := range list {
		obs, err := observe(ctx, tx, v)
		if err != nil {
			return retired, fmt.Errorf("rule %d: %w", v.RuleID, err)
		}
		if obs.AttackSources < threshold {
			continue
		}
		reason := fmt.Sprintf("automatic: attack-like requests at the excluded target from %d sources (threshold %d)", obs.AttackSources, threshold)
		version, pub, err := s.retireEffective(ctx, tx, org, "", v.RuleID, reason)
		if err != nil {
			return retired, err
		}
		if err := audit.Append(ctx, tx, audit.Record{OrgID: org, ActorType: "system", ActorEmail: "rule-monitor",
			Action: "learning.rule.auto_rollback", ObjectType: "rule", ObjectID: strconv.FormatInt(v.RuleID, 10),
			Detail: map[string]any{"seclang_id": v.SecLangID, "version": version, "kind": v.Kind, "observation": obs, "bundle": pub.Version}}); err != nil {
			return retired, err
		}
		s.Logger.Warn("generated exclusion rolled back automatically", "org", org, "rule", v.RuleID, "seclang_id", v.SecLangID,
			"version", version, "attack_sources", obs.AttackSources, "bundle", pub.Version)
		retired++
	}
	return retired, nil
}
