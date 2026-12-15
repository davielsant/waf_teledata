package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/dataplane/rulelint"
)

// Continuous learning (ADR-0013): the learning engine proposes; people decide here. Approval turns a
// candidate into a rule version, publication ships the effective versions, rollback retires one.

var (
	reasonRE     = regexp.MustCompile(`^[^\x00-\x1f\x7f]{3,500}$`)
	candStateRE  = regexp.MustCompile(`^(proposed|failed|superseded|approved|rejected)$`)
	learnDefault = learningSettings{RequiredApprovals: 1, AutoRollbackReports: 3}
)

type learningSettings struct {
	RequiredApprovals   int `json:"required_approvals"`
	AutoRollbackReports int `json:"auto_rollback_reports"`
}

func loadSettings(ctx context.Context, tx pgx.Tx) (learningSettings, error) {
	st := learnDefault
	err := tx.QueryRow(ctx, `SELECT required_approvals, auto_rollback_reports FROM learning_settings`).Scan(&st.RequiredApprovals, &st.AutoRollbackReports)
	if errors.Is(err, pgx.ErrNoRows) {
		return learnDefault, nil
	}
	return st, err
}

func (s *Server) handleLearningStatus(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	type job struct {
		ID         int64           `json:"id"`
		Kind       string          `json:"kind"`
		State      string          `json:"state"`
		CreatedAt  time.Time       `json:"created_at"`
		StartedAt  *time.Time      `json:"started_at"`
		FinishedAt *time.Time      `json:"finished_at"`
		Error      *string         `json:"error"`
		Summary    json.RawMessage `json:"summary"`
	}
	var jobs []job
	var st learningSettings
	counts := map[string]int{}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var err error
		if st, err = loadSettings(r.Context(), tx); err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), `SELECT id, kind, state, created_at, started_at, finished_at, error, summary FROM learning_jobs ORDER BY id DESC LIMIT 10`)
		if err != nil {
			return err
		}
		if jobs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[job]); err != nil {
			return err
		}
		rows, err = tx.Query(r.Context(), `SELECT state, count(*) FROM candidate_rules GROUP BY state`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			counts[k] = n
		}
		return rows.Err()
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if jobs == nil {
		jobs = []job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": st, "jobs": jobs, "candidates": counts})
}

func (s *Server) handleLearningJob(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var id int64
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO learning_jobs (org_id, kind, requested_by)
			SELECT $1, 'manual', $2 WHERE NOT EXISTS (SELECT 1 FROM learning_jobs WHERE state IN ('queued', 'running')) RETURNING id`,
			sess.OrgID, sess.UserID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusConflict, "an analysis is already queued or running")
		}
		if err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "learning.job.request", "learning_job", strconv.FormatInt(id, 10), nil)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "state": "queued"})
}

type candidateRow struct {
	ID         int64           `json:"id"`
	Site       string          `json:"site"`
	Kind       string          `json:"kind"`
	Title      string          `json:"title"`
	SecLangID  int             `json:"seclang_id"`
	Confidence float64         `json:"confidence"`
	FPRisk     string          `json:"fp_risk"`
	State      string          `json:"state"`
	Metrics    json.RawMessage `json:"metrics"`
	Approvals  int             `json:"approvals"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

func (s *Server) handleCandidates(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	state := r.URL.Query().Get("state")
	if state == "" {
		state = "proposed"
	}
	if state != "all" && !candStateRE.MatchString(state) {
		writeErr(w, http.StatusBadRequest, "invalid state")
		return
	}
	var list []candidateRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT c.id, c.site_name, c.kind, c.title, c.seclang_id, c.confidence::float8, c.fp_risk, c.state, c.metrics,
			(SELECT count(*) FROM approvals a WHERE a.object_type = 'candidate_rule' AND a.object_id = c.id AND a.decision = 'approve')::int,
			c.created_at, c.updated_at
			FROM candidate_rules c WHERE ($1 = 'all' OR c.state = $1) ORDER BY c.id DESC LIMIT 200`, state)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[candidateRow])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []candidateRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": list})
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errf(http.StatusBadRequest, "invalid id")
	}
	return id, nil
}

func (s *Server) handleCandidate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	type test struct {
		Kind     string `json:"kind"`
		InputRef string `json:"input_ref"`
		Request  string `json:"request"`
		Expected string `json:"expected"`
		Before   string `json:"before"`
		After    string `json:"after"`
		Passed   bool   `json:"passed"`
	}
	type decision struct {
		Email    string    `json:"email"`
		Decision string    `json:"decision"`
		Reason   string    `json:"reason"`
		At       time.Time `json:"decided_at"`
	}
	out := map[string]any{}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var c candidateRow
		var seclang, rationale, inputs string
		var evidence json.RawMessage
		var lint []string
		err := tx.QueryRow(r.Context(), `SELECT id, site_name, kind, title, seclang_id, confidence::float8, fp_risk, state, metrics, 0, created_at, updated_at,
			seclang, rationale, evidence, lint_errors, inputs_sha256 FROM candidate_rules WHERE id = $1`, id).
			Scan(&c.ID, &c.Site, &c.Kind, &c.Title, &c.SecLangID, &c.Confidence, &c.FPRisk, &c.State, &c.Metrics, &c.Approvals, &c.CreatedAt, &c.UpdatedAt,
				&seclang, &rationale, &evidence, &lint, &inputs)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "candidate not found")
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), `SELECT kind, input_ref, request, expected, before_result, after_result, passed
			FROM candidate_rule_tests WHERE candidate_id = $1 ORDER BY kind, id`, id)
		if err != nil {
			return err
		}
		tests, err := pgx.CollectRows(rows, pgx.RowToStructByPos[test])
		if err != nil {
			return err
		}
		rows, err = tx.Query(r.Context(), `SELECT u.email, a.decision, a.reason, a.decided_at FROM approvals a JOIN users u ON u.id = a.decided_by
			WHERE a.object_type = 'candidate_rule' AND a.object_id = $1 ORDER BY a.id`, id)
		if err != nil {
			return err
		}
		decisions, err := pgx.CollectRows(rows, pgx.RowToStructByPos[decision])
		if err != nil {
			return err
		}
		for _, d := range decisions {
			if d.Decision == "approve" {
				c.Approvals++
			}
		}
		st, err := loadSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		if tests == nil {
			tests = []test{}
		}
		if decisions == nil {
			decisions = []decision{}
		}
		out = map[string]any{"candidate": c, "seclang": seclang, "rationale": rationale, "evidence": evidence, "lint_errors": lint,
			"inputs_sha256": inputs, "tests": tests, "decisions": decisions, "required_approvals": st.RequiredApprovals}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCandidateDecision records one person's approval or rejection. A candidate becomes a rule
// version only when the required number of distinct people approved it; one rejection is final.
// Approval does not deploy: the rule ships with the next publication.
func (s *Server) handleCandidateDecision(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Decision != "approve" && req.Decision != "reject" {
		writeErr(w, http.StatusBadRequest, "decision must be approve or reject")
		return
	}
	if !reasonRE.MatchString(req.Reason) {
		writeErr(w, http.StatusBadRequest, "a reason of 3-500 characters is required")
		return
	}
	out := map[string]any{}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var site, kind, fp, seclang, title, state string
		var secID int
		var lint []string
		var metrics json.RawMessage
		err := tx.QueryRow(r.Context(), `SELECT site_name, kind, fingerprint, seclang, seclang_id, title, state, lint_errors, metrics
			FROM candidate_rules WHERE id = $1 FOR UPDATE`, id).Scan(&site, &kind, &fp, &seclang, &secID, &title, &state, &lint, &metrics)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "candidate not found")
		}
		if err != nil {
			return err
		}
		if state != "proposed" {
			return errf(http.StatusConflict, "candidate is %s: only proposed candidates can be decided", state)
		}
		var m struct {
			GatePassed bool `json:"gate_passed"`
		}
		if json.Unmarshal(metrics, &m) != nil || !m.GatePassed || len(lint) > 0 {
			return errf(http.StatusConflict, "candidate did not pass lint and replay")
		}
		if errs := rulelint.Lint(kind, seclang, secID); len(errs) > 0 { // checked again, independently of the engine
			return errf(http.StatusConflict, "candidate fails the rule policy: %s", strings.Join(errs, "; "))
		}
		tag, err := tx.Exec(r.Context(), `INSERT INTO approvals (org_id, object_type, object_id, decided_by, decision, reason)
			VALUES ($1, 'candidate_rule', $2, $3, $4, $5) ON CONFLICT DO NOTHING`, sess.OrgID, id, sess.UserID, req.Decision, req.Reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusConflict, "you already decided on this candidate")
		}
		obj := strconv.FormatInt(id, 10)
		if req.Decision == "reject" {
			if _, err := tx.Exec(r.Context(), `UPDATE candidate_rules SET state = 'rejected', decided_at = now(), updated_at = now() WHERE id = $1`, id); err != nil {
				return err
			}
			out = map[string]any{"state": "rejected"}
			return s.record(r.Context(), tx, sess, "learning.candidate.reject", "candidate_rule", obj, map[string]any{"reason": req.Reason, "seclang_id": secID})
		}
		st, err := loadSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		var approvers []string
		rows, err := tx.Query(r.Context(), `SELECT decided_by::text FROM approvals WHERE object_type = 'candidate_rule' AND object_id = $1 AND decision = 'approve' ORDER BY id`, id)
		if err != nil {
			return err
		}
		if approvers, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		if len(approvers) < st.RequiredApprovals {
			out = map[string]any{"state": "proposed", "approvals": len(approvers), "required_approvals": st.RequiredApprovals}
			return s.record(r.Context(), tx, sess, "learning.candidate.approve", "candidate_rule", obj,
				map[string]any{"reason": req.Reason, "approvals": len(approvers), "required": st.RequiredApprovals})
		}
		// Enough people approved: the candidate becomes the next version of its rule.
		var ruleID int64
		var ruleSecID int
		err = tx.QueryRow(r.Context(), `SELECT id, seclang_id FROM rules WHERE fingerprint = $1`, fp).Scan(&ruleID, &ruleSecID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if err := tx.QueryRow(r.Context(), `INSERT INTO rules (org_id, site_name, fingerprint, seclang_id, kind, title) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
				sess.OrgID, site, fp, secID, kind, title).Scan(&ruleID); err != nil {
				return err
			}
		case err != nil:
			return err
		case ruleSecID != secID:
			return errf(http.StatusConflict, "candidate rule id %d differs from the rule's id %d", secID, ruleSecID)
		}
		var version int
		if err := tx.QueryRow(r.Context(), `INSERT INTO rule_versions (org_id, rule_id, version, seclang, author_kind, candidate_id, approved_by)
			SELECT $1, $2, coalesce(max(version), 0) + 1, $3, 'learning', $4, $5::uuid[] FROM rule_versions WHERE rule_id = $2 RETURNING version`,
			sess.OrgID, ruleID, seclang, id, approvers).Scan(&version); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE candidate_rules SET state = 'approved', decided_at = now(), updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		// Undecided alternatives for the same fingerprint give way to the approved one.
		if _, err := tx.Exec(r.Context(), `UPDATE candidate_rules SET state = 'superseded', updated_at = now()
			WHERE fingerprint = $1 AND id <> $2 AND state = 'proposed'`, fp, id); err != nil {
			return err
		}
		out = map[string]any{"state": "approved", "approvals": len(approvers), "required_approvals": st.RequiredApprovals,
			"rule_id": ruleID, "seclang_id": secID, "version": version, "deployed": false}
		return s.record(r.Context(), tx, sess, "learning.candidate.approve", "candidate_rule", obj,
			map[string]any{"reason": req.Reason, "approvals": len(approvers), "rule_id": ruleID, "seclang_id": secID, "version": version})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	type version struct {
		ID           int64      `json:"id"`
		Version      int        `json:"version"`
		State        string     `json:"state"`
		SecLang      string     `json:"seclang"`
		CandidateID  *int64     `json:"candidate_id"`
		ApprovedBy   []string   `json:"approved_by"`
		CreatedAt    time.Time  `json:"created_at"`
		RetiredAt    *time.Time `json:"retired_at"`
		RetiredBy    *string    `json:"retired_by"`
		RetireReason *string    `json:"retire_reason"`
		LastBundle   *string    `json:"last_bundle"`
	}
	type rule struct {
		ID        int64     `json:"id"`
		Site      string    `json:"site"`
		SecLangID int       `json:"seclang_id"`
		Kind      string    `json:"kind"`
		Title     string    `json:"title"`
		CreatedAt time.Time `json:"created_at"`
		Effective *int      `json:"effective_version"`
		Reports   int       `json:"fp_reports"`
		Versions  []version `json:"versions"`
	}
	var list []rule
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT r.id, r.site_name, r.seclang_id, r.kind, r.title, r.created_at,
			(SELECT max(version) FROM rule_versions v WHERE v.rule_id = r.id AND v.state = 'approved'),
			(SELECT count(*) FROM false_positive_reports f WHERE r.seclang_id = ANY(f.rule_ids))::int
			FROM rules r ORDER BY r.id DESC LIMIT 200`)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (rule, error) {
			var x rule
			err := row.Scan(&x.ID, &x.Site, &x.SecLangID, &x.Kind, &x.Title, &x.CreatedAt, &x.Effective, &x.Reports)
			return x, err
		})
		if err != nil {
			return err
		}
		for i := range list {
			rows, err := tx.Query(r.Context(), `SELECT v.id, v.version, v.state, v.seclang, v.candidate_id,
				ARRAY(SELECT u.email FROM users u WHERE u.id = ANY(v.approved_by) ORDER BY u.email),
				v.created_at, v.retired_at, (SELECT email FROM users WHERE id = v.retired_by), v.retire_reason,
				(SELECT bundle_version FROM rule_deployments d WHERE d.rule_version_id = v.id ORDER BY d.id DESC LIMIT 1)
				FROM rule_versions v WHERE v.rule_id = $1 ORDER BY v.version DESC`, list[i].ID)
			if err != nil {
				return err
			}
			if list[i].Versions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[version]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []rule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": list, "bundle": s.bundleState()})
}

// retireEffective retires the rule's effective version (the previous approved version, if any,
// takes effect) and publishes at once. userID is empty for automatic rollback.
func (s *Server) retireEffective(ctx context.Context, tx pgx.Tx, orgID, userID string, ruleID int64, reason string) (int, publication, error) {
	var version int
	var vid int64
	err := tx.QueryRow(ctx, `SELECT id, version FROM rule_versions WHERE rule_id = $1 AND state = 'approved' ORDER BY version DESC LIMIT 1 FOR UPDATE`, ruleID).
		Scan(&vid, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, publication{}, errf(http.StatusConflict, "rule has no active version")
	}
	if err != nil {
		return 0, publication{}, err
	}
	var by *string
	if userID != "" {
		by = &userID
	}
	if _, err := tx.Exec(ctx, `UPDATE rule_versions SET state = 'retired', retired_at = now(), retired_by = $2, retire_reason = $3 WHERE id = $1`,
		vid, by, reason); err != nil {
		return 0, publication{}, err
	}
	pub, err := s.publishBundle(ctx, tx, orgID, userID)
	return version, pub, err
}

func (s *Server) handleRuleRollback(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !allowed(sess.Roles, PermPublish) { // rollback publishes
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
	var version int
	var pub publication
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var err error
		if version, pub, err = s.retireEffective(r.Context(), tx, sess.OrgID, sess.UserID, id, req.Reason); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "learning.rule.rollback", "rule", strconv.FormatInt(id, 10),
			map[string]any{"version": version, "reason": req.Reason, "bundle": pub.Version})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"retired_version": version, "bundle": pub.Version, "generated_rules": pub.Generated})
}

func (s *Server) handleLearningSettings(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req learningSettings
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.RequiredApprovals != 1 && req.RequiredApprovals != 2 {
		writeErr(w, http.StatusBadRequest, "required_approvals must be 1 or 2")
		return
	}
	if req.AutoRollbackReports < 0 || req.AutoRollbackReports > 1000 {
		writeErr(w, http.StatusBadRequest, "auto_rollback_reports must be 0-1000 (0 = off)")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		before, err := loadSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO learning_settings (org_id, required_approvals, auto_rollback_reports, updated_by)
			VALUES ($1,$2,$3,$4) ON CONFLICT (org_id) DO UPDATE SET required_approvals = $2, auto_rollback_reports = $3, updated_by = $4, updated_at = now()`,
			sess.OrgID, req.RequiredApprovals, req.AutoRollbackReports, sess.UserID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "learning.settings.update", "learning_settings", sess.OrgID,
			map[string]any{"before": before, "after": req})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

// handleFalsePositive records an operator's judgement that an event was a false positive. Reports
// feed the learning engine (lower thresholds for that cluster) and the post-deploy monitor.
func (s *Server) handleFalsePositive(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	eventID := r.PathValue("id")
	if eventID == "" || len(eventID) > 128 {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if req.Notes != "" && !reasonRE.MatchString(req.Notes) {
		writeErr(w, http.StatusBadRequest, "notes must be 3-500 characters")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var ts time.Time
		var site string
		var ids []int32
		err := tx.QueryRow(r.Context(), `SELECT ts, site_name, rule_ids FROM security_events WHERE event_id = $1 ORDER BY ts DESC LIMIT 1`, eventID).
			Scan(&ts, &site, &ids)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "event not found")
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `INSERT INTO false_positive_reports (org_id, event_id, event_ts, site_name, rule_ids, reported_by, notes)
			VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, sess.OrgID, eventID, ts, site, ids, sess.UserID, req.Notes)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusConflict, "you already reported this event")
		}
		return s.record(r.Context(), tx, sess, "event.false_positive.report", "security_event", eventID,
			map[string]any{"site": site, "rule_ids": ids})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"reported": true})
}

// MonitorRules retires deployed virtual patches whose events collected at least the organization's
// auto_rollback_reports false-positive reports since their version was approved, and publishes
// (ADR-0013 §9). Every rollback is an audited system action.
func (s *Server) MonitorRules(ctx context.Context) (int, error) {
	if s.SigningKey == nil {
		return 0, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text FROM organizations WHERE status = 'active' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	total := 0
	for _, org := range orgs {
		err := s.withOrg(ctx, org, func(tx pgx.Tx) error {
			st, err := loadSettings(ctx, tx)
			if err != nil || st.AutoRollbackReports == 0 {
				return err
			}
			type due struct {
				RuleID    int64
				SecLangID int
				Version   int
				Reports   int
			}
			rows, err := tx.Query(ctx, `SELECT r.id, r.seclang_id, v.version, count(f.id)::int
				FROM rules r
				JOIN LATERAL (SELECT version, created_at FROM rule_versions WHERE rule_id = r.id AND state = 'approved' ORDER BY version DESC LIMIT 1) v ON true
				JOIN false_positive_reports f ON r.seclang_id = ANY(f.rule_ids) AND f.created_at >= v.created_at
				WHERE r.kind = 'virtual-patch'
				GROUP BY r.id, r.seclang_id, v.version HAVING count(f.id) >= $1 ORDER BY r.id`, st.AutoRollbackReports)
			if err != nil {
				return err
			}
			list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
			if err != nil || len(list) == 0 {
				return err
			}
			for _, d := range list {
				reason := fmt.Sprintf("automatic: %d false-positive reports (threshold %d)", d.Reports, st.AutoRollbackReports)
				version, pub, err := s.retireEffective(ctx, tx, org, "", d.RuleID, reason)
				if err != nil {
					return err
				}
				if err := audit.Append(ctx, tx, audit.Record{OrgID: org, ActorType: "system", ActorEmail: "rule-monitor",
					Action: "learning.rule.auto_rollback", ObjectType: "rule", ObjectID: strconv.FormatInt(d.RuleID, 10),
					Detail: map[string]any{"seclang_id": d.SecLangID, "version": version, "reports": d.Reports, "bundle": pub.Version}}); err != nil {
					return err
				}
				s.Logger.Warn("generated rule rolled back automatically", "org", org, "rule", d.RuleID, "seclang_id", d.SecLangID,
					"version", version, "reports", d.Reports, "bundle", pub.Version)
				total++
			}
			return nil
		})
		if err != nil {
			return total, fmt.Errorf("org %s: %w", org, err)
		}
	}
	return total, nil
}

// RunRuleMonitor calls MonitorRules every interval until ctx ends.
func (s *Server) RunRuleMonitor(ctx context.Context, interval time.Duration) {
	for {
		if _, err := s.MonitorRules(ctx); err != nil {
			s.Logger.Error("rule monitor", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
