import { FormEvent, useEffect, useState } from 'react';
import { api, can, fmtTime, Me } from '../api';

// Continuous learning (ADR-0013): the engine proposes, people decide. Every value comes from the API
// and is rendered as text (escaped by React), including rule text and replayed requests.

interface SetMetrics {
  total: number;
  before: number;
  after: number;
  passed: number;
  failed: number;
}

interface Metrics {
  kind: string;
  cluster?: SetMetrics;
  legit?: SetMetrics;
  attack?: SetMetrics;
  attack_regressions?: number;
  crs_version?: string;
  rx_engine?: string;
  legit_corpus?: string;
  attack_corpus?: string;
  inputs_sha256?: string;
  cost_measured?: { before_us_per_request: number; after_us_per_request: number };
  gate_passed?: boolean;
  gate_reasons?: string[];
  fp_risk?: string;
}

interface Candidate {
  id: number;
  site: string;
  kind: string;
  title: string;
  seclang_id: number;
  confidence: number;
  fp_risk: string;
  state: string;
  metrics: Metrics;
  approvals: number;
  created_at: string;
  updated_at: string;
}

interface Detail {
  candidate: Candidate;
  seclang: string;
  rationale: string;
  evidence: Record<string, unknown>;
  lint_errors: string[];
  inputs_sha256: string;
  required_approvals: number;
  tests: { kind: string; input_ref: string; request: string; expected: string; before: string; after: string; passed: boolean }[];
  decisions: { email: string; decision: string; reason: string; decided_at: string }[];
}

interface Version {
  id: number;
  version: number;
  state: string;
  seclang: string;
  candidate_id: number | null;
  approved_by: string[];
  created_at: string;
  retired_at: string | null;
  retired_by: string | null;
  retire_reason: string | null;
  last_bundle: string | null;
  mode: 'shadow' | 'enforce';
  enforced_at: string | null;
  promoted_by: string | null;
}

// What real traffic says about the effective version since it was shadowed or enforced (ADR-0019).
interface Observation {
  mode: 'shadow' | 'enforce';
  since: string;
  events: number;
  truncated: boolean;
  sources: number;
  matches?: number;
  added?: number;
  added_unflagged?: number;
  hits?: number;
  unblocked?: number;
  attack_like?: number;
  attack_sources?: number;
}

interface SiteThresholds {
  site: string;
  min_sources: number | null;
  min_values: number | null;
  max_flagged_pct: number | null;
}

interface Settings {
  required_approvals: number;
  auto_rollback_reports: number;
  shadow_stage: boolean;
  exclusion_watch_sources: number;
  min_sources: number;
  min_values: number;
  max_flagged_pct: number;
  site_thresholds: SiteThresholds[];
}

interface RuleRow {
  id: number;
  site: string;
  seclang_id: number;
  kind: string;
  title: string;
  created_at: string;
  effective_version: number | null;
  fp_reports: number;
  versions: Version[];
  observation: Observation | null;
  observation_error?: string;
}

interface Status {
  settings: Settings;
  jobs: { id: number; kind: string; state: string; created_at: string; finished_at: string | null; error: string | null; summary: Record<string, number> }[];
  candidates: Record<string, number>;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

function observed(r: RuleRow) {
  const o = r.observation;
  if (r.observation_error) return `not observed: ${r.observation_error}`;
  if (!o) return '—';
  const since = `since ${fmtTime(o.since)}${o.truncated ? ` (newest ${o.events} events)` : ''}`;
  if (r.kind === 'exclusion') {
    const attack = `attack-like at the target ${o.attack_like ?? 0} from ${o.attack_sources ?? 0} sources`;
    return o.mode === 'shadow'
      ? `would unblock ${o.unblocked ?? 0} of ${o.hits ?? 0} matches from ${o.sources} sources; ${attack} · ${since}`
      : `${attack} · ${since}`;
  }
  return o.mode === 'shadow'
    ? `matched ${o.matches ?? 0} requests from ${o.sources} sources; would newly block ${o.added ?? 0}, ${o.added_unflagged ?? 0} of them from sources not flagged elsewhere · ${since}`
    : `blocked ${o.matches ?? 0} requests from ${o.sources} sources · ${since}`;
}

function replaySummary(m: Metrics) {
  if (!m.cluster) return '—';
  if (m.kind === 'exclusion') {
    return `unblocks ${m.cluster.total - m.cluster.after}/${m.cluster.total} observed; attack regressions ${m.attack_regressions ?? 0}/${m.attack?.before ?? 0}`;
  }
  return `matches ${m.cluster.after}/${m.cluster.total} observed; legit matched ${m.legit?.after ?? 0}/${m.legit?.total ?? 0}`;
}

export default function LearningPage({ me }: { me: Me }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [state, setState] = useState('proposed');
  const [list, setList] = useState<Candidate[]>([]);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [rules, setRules] = useState<RuleRow[]>([]);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [settings, setSettings] = useState<Settings>({
    required_approvals: 1,
    auto_rollback_reports: 3,
    shadow_stage: true,
    exclusion_watch_sources: 3,
    min_sources: 5,
    min_values: 3,
    max_flagged_pct: 10,
    site_thresholds: [],
  });
  const [skipShadow, setSkipShadow] = useState(false);
  const approve = can(me, 'rules:approve');

  const load = async (st = state) => {
    try {
      const s = await api<Status>('GET', '/api/learning/status');
      setStatus(s);
      setSettings(s.settings);
      setList((await api<{ candidates: Candidate[] }>('GET', `/api/learning/candidates?state=${st}`)).candidates);
      setRules((await api<{ rules: RuleRow[] }>('GET', '/api/learning/rules')).rules);
    } catch (e) {
      setError(errText(e));
    }
  };
  useEffect(() => {
    load();
  }, []);

  const run = async (fn: () => Promise<string>) => {
    setError('');
    setNotice('');
    try {
      setNotice(await fn());
      await load();
    } catch (e) {
      setError(errText(e));
    }
  };

  const open = async (id: number) => {
    try {
      setDetail(await api<Detail>('GET', `/api/learning/candidates/${id}`));
      setReason('');
    } catch (e) {
      setError(errText(e));
    }
  };

  const decide = (decision: 'approve' | 'reject') =>
    run(async () => {
      if (!detail) return '';
      const r = await api<{ state: string; approvals?: number; required_approvals?: number; version?: number; mode?: string }>(
        'POST',
        `/api/learning/candidates/${detail.candidate.id}/decision`,
        { decision, reason, skip_shadow: decision === 'approve' && skipShadow },
      );
      await open(detail.candidate.id);
      setSkipShadow(false);
      if (r.state === 'approved')
        return r.mode === 'shadow'
          ? `Approved: rule ${detail.candidate.seclang_id} version ${r.version} starts in shadow with the next publication; promote it under Generated rules.`
          : `Approved: rule ${detail.candidate.seclang_id} version ${r.version} is enforced with the next publication.`;
      if (r.state === 'rejected') return 'Rejected.';
      return `Approval recorded (${r.approvals} of ${r.required_approvals}).`;
    });

  const rollback = (r: RuleRow) =>
    run(async () => {
      const x = await api<{ retired_version: number; bundle: string }>('POST', `/api/learning/rules/${r.id}/rollback`, { reason });
      return `Rule ${r.seclang_id} version ${x.retired_version} retired; bundle ${x.bundle} published.`;
    });

  const promote = (r: RuleRow) =>
    run(async () => {
      const x = await api<{ version: number; bundle: string }>('POST', `/api/learning/rules/${r.id}/promote`, { reason });
      return `Rule ${r.seclang_id} version ${x.version} enforced; bundle ${x.bundle} published.`;
    });

  const setSite = (i: number, field: keyof Omit<SiteThresholds, 'site'>, value: string) => {
    const list = settings.site_thresholds.slice();
    list[i] = { ...list[i], [field]: value === '' ? null : Number(value) };
    setSettings({ ...settings, site_thresholds: list });
  };

  const queue = () =>
    run(async () => {
      const r = await api<{ id: number }>('POST', '/api/learning/jobs');
      return `Analysis ${r.id} queued.`;
    });

  const saveSettings = (ev: FormEvent) => {
    ev.preventDefault();
    run(async () => {
      await api('PUT', '/api/learning/settings', settings);
      return 'Settings saved.';
    });
  };

  const c = detail?.candidate;
  return (
    <section>
      <header className="page-head">
        <h1>Continuous learning</h1>
        {can(me, 'learning:run') && <button onClick={queue}>Run analysis now</button>}
      </header>
      <p className="muted">
        The learning engine proposes rules from recorded events after lint and replay. Nothing it proposes reaches the WAF until{' '}
        {status?.settings.required_approvals === 2 ? 'two people approve it' : 'a person approves it'} and the configuration is published.
        {status?.settings.shadow_stage && ' Approved rules start in shadow: they are measured on real traffic until a person promotes them.'}
      </p>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {status && (
        <div className="tiles">
          {['proposed', 'approved', 'rejected', 'failed'].map((k) => (
            <div className="tile" key={k}>
              <div className="tile-label">{k}</div>
              <div className="tile-value">{status.candidates[k] ?? 0}</div>
            </div>
          ))}
          <div className="tile">
            <div className="tile-label">Last analysis</div>
            <div className="tile-value small">
              {status.jobs[0] ? `${status.jobs[0].state} · ${fmtTime(status.jobs[0].finished_at ?? status.jobs[0].created_at)}` : 'none yet'}
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <div className="page-head">
          <h2>Candidates</h2>
          <select
            value={state}
            onChange={(e) => {
              setState(e.target.value);
              setDetail(null);
              load(e.target.value);
            }}
          >
            {['proposed', 'approved', 'rejected', 'failed', 'superseded', 'all'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </div>
        {list.length === 0 ? (
          <p className="muted">No candidates in this state.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Site</th>
                  <th>Kind</th>
                  <th>Proposal</th>
                  <th>Confidence</th>
                  <th>Replay</th>
                  <th>Risk</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {list.map((x) => (
                  <tr key={x.id} className="clickable" onClick={() => open(x.id)}>
                    <td className="mono">{x.id}</td>
                    <td>{x.site}</td>
                    <td>{x.kind}</td>
                    <td>{x.title}</td>
                    <td>{x.confidence.toFixed(2)}</td>
                    <td>{replaySummary(x.metrics)}</td>
                    <td>{x.fp_risk}</td>
                    <td>{x.state}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {detail && c && (
        <div className="card">
          <h2>
            Candidate {c.id}: {c.title}
          </h2>
          <p>{detail.rationale}</p>
          <dl className="kv">
            <dt>State</dt>
            <dd>
              {c.state} · approvals {c.approvals} of {detail.required_approvals}
            </dd>
            <dt>Rule ID</dt>
            <dd className="mono">{c.seclang_id}</dd>
            <dt>Risk</dt>
            <dd>{c.fp_risk}</dd>
            <dt>Replay</dt>
            <dd>
              {replaySummary(c.metrics)} · CRS {c.metrics.crs_version} · @rx {c.metrics.rx_engine} · corpora {c.metrics.legit_corpus}
              {c.metrics.cost_measured &&
                ` · measured ${c.metrics.cost_measured.before_us_per_request} → ${c.metrics.cost_measured.after_us_per_request} µs/request`}
            </dd>
            <dt>Replay inputs (SHA-256)</dt>
            <dd className="mono break">{detail.inputs_sha256 || '—'}</dd>
            {(c.metrics.gate_reasons ?? []).length > 0 && (
              <>
                <dt>Gate</dt>
                <dd>{(c.metrics.gate_reasons ?? []).join('; ')}</dd>
              </>
            )}
            {detail.lint_errors.length > 0 && (
              <>
                <dt>Lint</dt>
                <dd>{detail.lint_errors.join('; ')}</dd>
              </>
            )}
            <dt>Evidence</dt>
            <dd className="mono break">{JSON.stringify(detail.evidence)}</dd>
          </dl>
          <pre className="code">{detail.seclang}</pre>
          {detail.decisions.length > 0 && (
            <ul>
              {detail.decisions.map((d, i) => (
                <li key={i}>
                  {fmtTime(d.decided_at)} · {d.email} · {d.decision}: {d.reason}
                </li>
              ))}
            </ul>
          )}
          {approve && c.state === 'proposed' && (
            <div className="filters">
              <input placeholder="Reason (required)" value={reason} onChange={(e) => setReason(e.target.value)} />
              {c.kind === 'virtual-patch' && status?.settings.shadow_stage && (
                <label>
                  <input type="checkbox" checked={skipShadow} onChange={(e) => setSkipShadow(e.target.checked)} /> Enforce at once (skip shadow)
                </label>
              )}
              <button onClick={() => decide('approve')}>Approve</button>
              <button className="ghost danger" onClick={() => decide('reject')}>
                Reject
              </button>
            </div>
          )}
          <h3>Replayed requests</h3>
          <div className="table-wrap">
            <table className="compact">
              <thead>
                <tr>
                  <th>Set</th>
                  <th>Input</th>
                  <th>Request</th>
                  <th>Expected</th>
                  <th>Without</th>
                  <th>With</th>
                  <th>OK</th>
                </tr>
              </thead>
              <tbody>
                {detail.tests.map((t, i) => (
                  <tr key={i}>
                    <td>{t.kind}</td>
                    <td className="mono">{t.input_ref}</td>
                    <td className="mono break">{t.request}</td>
                    <td>{t.expected}</td>
                    <td>{t.before}</td>
                    <td>{t.after}</td>
                    <td>{t.passed ? 'yes' : 'NO'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <h2>Generated rules</h2>
        {rules.length === 0 ? (
          <p className="muted">No approved rules yet.</p>
        ) : (
          <>
            {approve && can(me, 'bundle:publish') && (
              <div className="filters">
                <input placeholder="Reason for a promotion or rollback (required)" value={reason} onChange={(e) => setReason(e.target.value)} />
              </div>
            )}
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Site</th>
                    <th>Kind</th>
                    <th>Title</th>
                    <th>Effective</th>
                    <th>Observed in traffic</th>
                    <th>FP reports</th>
                    <th>Versions</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.seclang_id}</td>
                      <td>{r.site}</td>
                      <td>{r.kind}</td>
                      <td>{r.title}</td>
                      <td>
                        {r.effective_version ? `v${r.effective_version} ${r.observation?.mode ?? ''}` : 'none (retired)'}
                      </td>
                      <td>{r.effective_version ? observed(r) : '—'}</td>
                      <td>{r.fp_reports}</td>
                      <td>
                        {r.versions.map((v) => (
                          <div key={v.id}>
                            v{v.version} {v.state} {v.mode} · approved by {v.approved_by.join(', ')} · {fmtTime(v.created_at)}
                            {v.enforced_at && ` · enforced ${fmtTime(v.enforced_at)}${v.promoted_by ? ` by ${v.promoted_by}` : ''}`}
                            {v.last_bundle && ` · bundle ${v.last_bundle}`}
                            {v.retire_reason && ` · retired by ${v.retired_by ?? 'system'}: ${v.retire_reason}`}
                          </div>
                        ))}
                      </td>
                      <td>
                        {approve && can(me, 'bundle:publish') && r.effective_version && r.observation?.mode === 'shadow' && (
                          <button onClick={() => promote(r)}>Promote v{r.effective_version}</button>
                        )}
                        {approve && can(me, 'bundle:publish') && r.effective_version && (
                          <button className="ghost danger" onClick={() => rollback(r)}>
                            Roll back v{r.effective_version}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>

      {can(me, 'learning:settings') && (
        <form className="card filters" onSubmit={saveSettings}>
          <h2>Settings</h2>
          <label>
            Approvals required{' '}
            <select value={settings.required_approvals} onChange={(e) => setSettings({ ...settings, required_approvals: Number(e.target.value) })}>
              <option value={1}>1 person</option>
              <option value={2}>2 people (two-person rule)</option>
            </select>
          </label>
          <label>
            Automatic rollback after{' '}
            <input
              type="number"
              min={0}
              max={1000}
              value={settings.auto_rollback_reports}
              onChange={(e) => setSettings({ ...settings, auto_rollback_reports: Number(e.target.value) })}
            />{' '}
            false-positive reports (0 = never)
          </label>
          <label>
            <input type="checkbox" checked={settings.shadow_stage} onChange={(e) => setSettings({ ...settings, shadow_stage: e.target.checked })} />{' '}
            Shadow stage: approved rules are observed (patches log, exclusions stay off) until promoted
          </label>
          <label>
            Retire an enforced exclusion when{' '}
            <input
              type="number"
              min={0}
              max={1000}
              value={settings.exclusion_watch_sources}
              onChange={(e) => setSettings({ ...settings, exclusion_watch_sources: Number(e.target.value) })}
            />{' '}
            sources send attack-like requests at its target (0 = never)
          </label>
          <label>
            Exclusions need{' '}
            <input type="number" min={1} max={1000} value={settings.min_sources} onChange={(e) => setSettings({ ...settings, min_sources: Number(e.target.value) })} />{' '}
            sources,{' '}
            <input type="number" min={1} max={1000} value={settings.min_values} onChange={(e) => setSettings({ ...settings, min_values: Number(e.target.value) })} />{' '}
            distinct values, at most{' '}
            <input
              type="number"
              min={1}
              max={100}
              value={settings.max_flagged_pct}
              onChange={(e) => setSettings({ ...settings, max_flagged_pct: Number(e.target.value) })}
            />{' '}
            % flagged sources
          </label>
          <h3>Per-site thresholds (empty = the values above)</h3>
          {settings.site_thresholds.map((t, i) => (
            <div key={i}>
              <input
                placeholder="site"
                value={t.site}
                onChange={(e) => {
                  const list = settings.site_thresholds.slice();
                  list[i] = { ...t, site: e.target.value };
                  setSettings({ ...settings, site_thresholds: list });
                }}
              />{' '}
              <input type="number" placeholder="sources" value={t.min_sources ?? ''} onChange={(e) => setSite(i, 'min_sources', e.target.value)} />{' '}
              <input type="number" placeholder="values" value={t.min_values ?? ''} onChange={(e) => setSite(i, 'min_values', e.target.value)} />{' '}
              <input type="number" placeholder="% flagged" value={t.max_flagged_pct ?? ''} onChange={(e) => setSite(i, 'max_flagged_pct', e.target.value)} />{' '}
              <button
                type="button"
                className="ghost danger"
                onClick={() => setSettings({ ...settings, site_thresholds: settings.site_thresholds.filter((_, j) => j !== i) })}
              >
                Remove
              </button>
            </div>
          ))}
          <button
            type="button"
            className="ghost"
            onClick={() =>
              setSettings({ ...settings, site_thresholds: [...settings.site_thresholds, { site: '', min_sources: null, min_values: null, max_flagged_pct: null }] })
            }
          >
            Add a site
          </button>
          <button>Save</button>
        </form>
      )}

      {status && status.jobs.length > 0 && (
        <div className="card table-wrap">
          <h2>Analyses</h2>
          <table className="compact">
            <thead>
              <tr>
                <th>ID</th>
                <th>Kind</th>
                <th>State</th>
                <th>Queued</th>
                <th>Finished</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {status.jobs.map((j) => (
                <tr key={j.id}>
                  <td className="mono">{j.id}</td>
                  <td>{j.kind}</td>
                  <td>{j.state}</td>
                  <td>{fmtTime(j.created_at)}</td>
                  <td>{fmtTime(j.finished_at)}</td>
                  <td>{j.error ? j.error : Object.entries(j.summary ?? {}).map(([k, v]) => `${k} ${v}`).join(' · ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
