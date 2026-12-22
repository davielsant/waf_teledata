// Package engine runs learning jobs (ADR-0013): extract → cluster → generate → lint → replay →
// store. It connects as waf_learning, which can read events and write only jobs and candidates
// (ADR-0007); every query runs with app.org_id set, under row-level security.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
	"github.com/davielsant/waf_teledata/learning/analyze"
	"github.com/davielsant/waf_teledata/learning/corpus"
	"github.com/davielsant/waf_teledata/learning/replay"
)

// Engine holds the dependencies of a learning run.
type Engine struct {
	Pool      *pgxpool.Pool
	Replay    replay.Env
	Analyze   analyze.Config
	Window    time.Duration // events considered (default 7 days)
	MaxEvents int           // per organization and job (default 100,000)
	Logger    *slog.Logger
	Now       func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Summary is stored with the job.
type Summary struct {
	Events     int `json:"events"`
	Candidates int `json:"candidates"`
	New        int `json:"new"`
	Updated    int `json:"updated"`
	Unchanged  int `json:"unchanged"` // decided by people already: never touched again
	Proposed   int `json:"proposed"`
	Failed     int `json:"failed"`
}

func (e *Engine) withOrg(ctx context.Context, org string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, e.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", org); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Orgs lists the organizations.
func (e *Engine) Orgs(ctx context.Context) ([]string, error) {
	rows, err := e.Pool.Query(ctx, `SELECT id::text FROM organizations WHERE status = 'active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Schedule queues a scheduled job when the organization has none queued or running and the last
// one is older than interval. Jobs left running by a stopped engine are marked failed.
func (e *Engine) Schedule(ctx context.Context, org string, interval time.Duration) error {
	return e.withOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE learning_jobs SET state = 'failed', finished_at = now(), error = 'engine stopped during the job'
			WHERE state = 'running' AND started_at < now() - interval '1 hour'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO learning_jobs (org_id, kind)
			SELECT $1, 'scheduled'
			WHERE NOT EXISTS (SELECT 1 FROM learning_jobs WHERE state IN ('queued', 'running'))
			  AND NOT EXISTS (SELECT 1 FROM learning_jobs WHERE kind = 'scheduled' AND created_at > now() - make_interval(secs => $2))`,
			org, interval.Seconds())
		return err
	})
}

// Claim marks the organization's oldest queued job running and returns it (0 when none).
func (e *Engine) Claim(ctx context.Context, org string) (int64, error) {
	var id int64
	err := e.withOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE learning_jobs SET state = 'running', started_at = now()
			WHERE id = (SELECT id FROM learning_jobs WHERE state = 'queued' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id`).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return id, err
}

// Finish records the job's outcome.
func (e *Engine) Finish(ctx context.Context, org string, job int64, sum Summary, runErr error) error {
	b, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	state, msg := "done", (*string)(nil)
	if runErr != nil {
		state = "failed"
		s := runErr.Error()
		if len(s) > 500 {
			s = s[:500]
		}
		msg = &s
	}
	return e.withOrg(ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE learning_jobs SET state = $2, finished_at = now(), summary = $3, error = $4 WHERE id = $1`,
			job, state, b, msg)
		return err
	})
}

// LoadEvents reads events (all, or only those with the given IDs).
func LoadEvents(ctx context.Context, tx pgx.Tx, since time.Time, max int, ids []string) ([]analyze.Event, error) {
	q := `SELECT event_id, ts, site_name, method, uri, user_agent, coalesce(host(src_ip), ''), engine,
		coalesce(anomaly_score, 0), coalesce(detail->'rules', '[]'::jsonb) FROM security_events `
	var rows pgx.Rows
	var err error
	if ids != nil {
		rows, err = tx.Query(ctx, q+`WHERE event_id = ANY($1)`, ids)
	} else {
		rows, err = tx.Query(ctx, q+`WHERE ts >= $1 ORDER BY ts DESC, event_id LIMIT $2`, since, max)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []analyze.Event
	for rows.Next() {
		var ev analyze.Event
		var rules []byte
		if err := rows.Scan(&ev.ID, &ev.TS, &ev.Site, &ev.Method, &ev.URI, &ev.UserAgent, &ev.SrcIP, &ev.Engine, &ev.Anomaly, &rules); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(rules, &ev.Rules); err != nil {
			return nil, fmt.Errorf("event %s rules: %w", ev.ID, err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// LoadSites returns the organization's sites that inspect traffic.
func LoadSites(ctx context.Context, tx pgx.Tx) (map[string]sitecfg.Site, error) {
	rows, err := tx.Query(ctx, `SELECT config FROM sites WHERE status = 'active' AND config IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	cfgs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	out := map[string]sitecfg.Site{}
	for _, c := range cfgs {
		var s sitecfg.Site
		if err := json.Unmarshal(c, &s); err != nil {
			return nil, err
		}
		if s.Mode != sitecfg.ModeMaintenance {
			out[s.Name] = s
		}
	}
	return out, nil
}

type existing struct {
	id        int64
	seclangID int
	sha       string
	state     string
}

type snapshot struct {
	events   []analyze.Event
	reported map[string]bool
	sites    map[string]sitecfg.Site
	ruleIDs  map[string]int        // fingerprint -> SecLang id of an approved rule
	cands    map[string][]existing // fingerprint -> candidates
	analyze  analyze.Config        // the engine's defaults with the organization's thresholds (ADR-0019)
}

func (e *Engine) load(ctx context.Context, org string) (*snapshot, error) {
	window, max := e.Window, e.MaxEvents
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	if max <= 0 {
		max = 100000
	}
	sn := &snapshot{reported: map[string]bool{}, ruleIDs: map[string]int{}, cands: map[string][]existing{}, analyze: e.Analyze}
	since := e.now().Add(-window)
	err := e.withOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		if sn.events, err = LoadEvents(ctx, tx, since, max, nil); err != nil {
			return err
		}
		if sn.sites, err = LoadSites(ctx, tx); err != nil {
			return err
		}
		if err := loadThresholds(ctx, tx, &sn.analyze); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT event_id FROM false_positive_reports WHERE event_ts >= $1`, since)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			sn.reported[id] = true
		}
		rows, err = tx.Query(ctx, `SELECT fingerprint, seclang_id FROM rules`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var fp string
			var id int
			if err := rows.Scan(&fp, &id); err != nil {
				return err
			}
			sn.ruleIDs[fp] = id
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT fingerprint, id, seclang_id, seclang_sha256, state FROM candidate_rules ORDER BY id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var fp string
			var x existing
			if err := rows.Scan(&fp, &x.id, &x.seclangID, &x.sha, &x.state); err != nil {
				return err
			}
			sn.cands[fp] = append(sn.cands[fp], x)
		}
		return rows.Err()
	})
	return sn, err
}

// loadThresholds applies the organization's exclusion thresholds and its per-site overrides
// (learning_settings, learning_site_thresholds; ADR-0019) on top of the engine's defaults.
func loadThresholds(ctx context.Context, tx pgx.Tx, cfg *analyze.Config) error {
	var minSources, minValues, maxFlagged int
	err := tx.QueryRow(ctx, `SELECT min_sources, min_values, max_flagged_pct FROM learning_settings`).Scan(&minSources, &minValues, &maxFlagged)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	default:
		cfg.MinSources, cfg.MinValues, cfg.MaxFlaggedShare = minSources, minValues, float64(maxFlagged)/100
	}
	rows, err := tx.Query(ctx, `SELECT site_name, coalesce(min_sources, 0), coalesce(min_values, 0), coalesce(max_flagged_pct, 0)
		FROM learning_site_thresholds`)
	if err != nil {
		return err
	}
	defer rows.Close()
	cfg.Sites = map[string]analyze.Thresholds{}
	for rows.Next() {
		var site string
		var t analyze.Thresholds
		var pct int
		if err := rows.Scan(&site, &t.MinSources, &t.MinValues, &pct); err != nil {
			return err
		}
		t.MaxFlaggedShare = float64(pct) / 100
		cfg.Sites[site] = t
	}
	return rows.Err()
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Run executes one job for one organization.
func (e *Engine) Run(ctx context.Context, org string, job int64) (Summary, error) {
	var sum Summary
	legit, err := corpus.Legit()
	if err != nil {
		return sum, err
	}
	attacks, err := corpus.Attacks()
	if err != nil {
		return sum, err
	}
	sn, err := e.load(ctx, org)
	if err != nil {
		return sum, fmt.Errorf("load: %w", err)
	}
	sum.Events = len(sn.events)
	inspecting := map[string]bool{}
	for n := range sn.sites {
		inspecting[n] = true
	}
	cands := analyze.Analyze(sn.events, sn.reported, inspecting, sn.analyze)
	sum.Candidates = len(cands)
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		if err := e.process(ctx, org, job, sn, c, legit, attacks, &sum); err != nil {
			return sum, fmt.Errorf("candidate %s: %w", c.Title, err)
		}
	}
	return sum, nil
}

func (e *Engine) process(ctx context.Context, org string, job int64, sn *snapshot, c analyze.Candidate,
	legit, attacks corpus.Corpus, sum *Summary) error {
	fp := c.Fingerprint()
	// A fingerprint keeps its SecLang id across versions: the approved rule's, else an earlier
	// candidate's; a new id is drawn only for something never proposed before.
	id := sn.ruleIDs[fp]
	if id == 0 && len(sn.cands[fp]) > 0 {
		id = sn.cands[fp][0].seclangID
	}
	if id == 0 {
		if err := e.withOrg(ctx, org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT nextval('generated_rule_id_seq')`).Scan(&id)
		}); err != nil {
			return err
		}
	}
	text := c.SecLang(id)
	textSHA := sha(text)
	var prior *existing
	for i := range sn.cands[fp] {
		if sn.cands[fp][i].sha == textSHA {
			prior = &sn.cands[fp][i]
		}
	}
	if prior != nil && (prior.state == "approved" || prior.state == "rejected") {
		sum.Unchanged++ // people decided: the engine never revisits it
		return nil
	}
	m := replay.Metrics{Kind: c.Kind}
	var tests []replay.Test
	lint := analyze.Lint(c.Kind, text, id)
	if len(lint) == 0 {
		var err error
		m, tests, err = replay.Run(e.Replay, replay.Input{Site: sn.sites[c.Site], Candidate: c, ID: id, SecLang: text, Legit: legit, Attacks: attacks})
		if err != nil {
			return err
		}
	} else {
		m.GateReasons = []string{"lint failed"}
		m.FPRisk = "not evaluated"
	}
	state := "proposed"
	if len(lint) > 0 || !m.GatePassed {
		state = "failed"
		sum.Failed++
	} else {
		sum.Proposed++
	}
	evidence, err := json.Marshal(c.Evidence)
	if err != nil {
		return err
	}
	metrics, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if lint == nil {
		lint = []string{}
	}
	return e.withOrg(ctx, org, func(tx pgx.Tx) error {
		var cid int64
		if prior == nil {
			err := tx.QueryRow(ctx, `INSERT INTO candidate_rules (org_id, job_id, site_name, kind, fingerprint, seclang_sha256, seclang_id,
				seclang, title, rationale, evidence, metrics, inputs_sha256, confidence, fp_risk, lint_errors, state)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
				org, job, c.Site, c.Kind, fp, textSHA, id, text, c.Title, c.Rationale, evidence, metrics, m.InputsSHA256,
				c.Confidence, m.FPRisk, lint, state).Scan(&cid)
			if err != nil {
				return err
			}
			sum.New++
		} else {
			cid = prior.id
			if _, err := tx.Exec(ctx, `UPDATE candidate_rules SET job_id = $2, title = $3, rationale = $4, evidence = $5, metrics = $6,
				inputs_sha256 = $7, confidence = $8, fp_risk = $9, lint_errors = $10, state = $11, updated_at = now() WHERE id = $1`,
				cid, job, c.Title, c.Rationale, evidence, metrics, m.InputsSHA256, c.Confidence, m.FPRisk, lint, state); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM candidate_rule_tests WHERE candidate_id = $1`, cid); err != nil {
				return err
			}
			sum.Updated++
		}
		// Older undecided SecLang for the same fingerprint gives way to this one.
		if _, err := tx.Exec(ctx, `UPDATE candidate_rules SET state = 'superseded', updated_at = now()
			WHERE fingerprint = $1 AND id <> $2 AND state IN ('proposed', 'failed')`, fp, cid); err != nil {
			return err
		}
		b := &pgx.Batch{}
		for _, t := range tests {
			b.Queue(`INSERT INTO candidate_rule_tests (org_id, candidate_id, kind, input_ref, request, expected, before_result, after_result, passed)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, org, cid, t.Kind, t.InputRef, t.Request, t.Expected, t.Before, t.After, t.Passed)
		}
		return tx.SendBatch(ctx, b).Close()
	})
}

// StoredCandidate is what Reproduce compares.
type StoredCandidate struct {
	ID      int64
	Site    string
	Kind    string
	SecLang string
	SecID   int
	Metrics replay.Metrics
}

// Reproduce replays a stored candidate from the database alone (its SecLang, its evidence and the
// stored events) and returns the stored and the new metrics, for the reproducibility check.
func (e *Engine) Reproduce(ctx context.Context, org string, candidate int64) (StoredCandidate, replay.Metrics, error) {
	var sc StoredCandidate
	var c analyze.Candidate
	var site sitecfg.Site
	var evidence, metrics []byte
	err := e.withOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id, site_name, kind, seclang, seclang_id, evidence, metrics FROM candidate_rules WHERE id = $1`, candidate).
			Scan(&sc.ID, &sc.Site, &sc.Kind, &sc.SecLang, &sc.SecID, &evidence, &metrics)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(evidence, &c.Evidence); err != nil {
			return err
		}
		if err := json.Unmarshal(metrics, &sc.Metrics); err != nil {
			return err
		}
		evs, err := LoadEvents(ctx, tx, time.Time{}, 0, c.Evidence.SampleEventIDs)
		if err != nil {
			return err
		}
		byID := map[string]analyze.Event{}
		for _, ev := range evs {
			byID[ev.ID] = ev
		}
		c.Kind, c.Site, c.Target, c.RuleID, c.RuleIDs, c.Category = sc.Kind, sc.Site, c.Evidence.Target, c.Evidence.RuleID, c.Evidence.RuleIDs, c.Evidence.Category
		analyze.Rebuild(&c, byID)
		sites, err := LoadSites(ctx, tx)
		if err != nil {
			return err
		}
		var ok bool
		if site, ok = sites[sc.Site]; !ok {
			return fmt.Errorf("site %s no longer inspects traffic", sc.Site)
		}
		return nil
	})
	if err != nil {
		return sc, replay.Metrics{}, err
	}
	legit, err := corpus.Legit()
	if err != nil {
		return sc, replay.Metrics{}, err
	}
	attacks, err := corpus.Attacks()
	if err != nil {
		return sc, replay.Metrics{}, err
	}
	m, _, err := replay.Run(e.Replay, replay.Input{Site: site, Candidate: c, ID: sc.SecID, SecLang: sc.SecLang, Legit: legit, Attacks: attacks})
	return sc, m, err
}

// Comparable drops the measured cost, which varies between runs by nature.
func Comparable(m replay.Metrics) replay.Metrics {
	m.CostMeasured = nil
	return m
}

// Loop schedules and runs jobs until ctx ends: every poll it claims queued jobs (manual ones from
// the dashboard included) and every interval it queues a scheduled job per organization.
func (e *Engine) Loop(ctx context.Context, interval, poll time.Duration) {
	for {
		orgs, err := e.Orgs(ctx)
		if err != nil {
			e.Logger.Error("list organizations", "err", err)
		}
		for _, org := range orgs {
			if err := e.Schedule(ctx, org, interval); err != nil {
				e.Logger.Error("schedule", "org", org, "err", err)
			}
			for {
				job, err := e.Claim(ctx, org)
				if err != nil {
					e.Logger.Error("claim job", "org", org, "err", err)
				}
				if job == 0 || err != nil {
					break
				}
				start := time.Now()
				jctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
				sum, runErr := e.Run(jctx, org, job)
				cancel()
				if err := e.Finish(ctx, org, job, sum, runErr); err != nil {
					e.Logger.Error("finish job", "job", job, "err", err)
				}
				lvl := slog.LevelInfo
				if runErr != nil {
					lvl = slog.LevelError
				}
				e.Logger.Log(ctx, lvl, "learning job", "org", org, "job", job, "events", sum.Events, "candidates", sum.Candidates,
					"new", sum.New, "proposed", sum.Proposed, "failed", sum.Failed, "seconds", int(time.Since(start).Seconds()),
					"err", errString(runErr))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(err.Error())
}
