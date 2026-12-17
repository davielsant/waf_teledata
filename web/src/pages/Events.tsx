import { FormEvent, Fragment, useEffect, useState } from 'react';
import { api, can, fmtTime, Me, SecurityEvent } from '../api';

interface Filters {
  site: string;
  action: string;
  category: string;
  ip: string;
  rule: string;
  q: string;
  hours: string;
}

const initial: Filters = { site: '', action: '', category: '', ip: '', rule: '', q: '', hours: '24' };

// Every value from an event is rendered as text by React (escaped); nothing is injected as HTML.
export default function EventsPage({ me }: { me: Me }) {
  const [filters, setFilters] = useState<Filters>(initial);
  const [events, setEvents] = useState<SecurityEvent[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [notes, setNotes] = useState('');

  // An operator's judgement feeds the learning engine and the post-deploy monitor (ADR-0013).
  const report = async (ev: SecurityEvent) => {
    setError('');
    setNotice('');
    try {
      await api('POST', `/api/events/${encodeURIComponent(ev.event_id)}/false-positive`, { notes });
      setNotes('');
      setNotice(`Event ${ev.event_id} reported as a false positive.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const load = async (f: Filters) => {
    const p = new URLSearchParams();
    (['site', 'action', 'category', 'ip', 'rule', 'q'] as const).forEach((k) => f[k] && p.set(k, f[k]));
    p.set('from', new Date(Date.now() - Number(f.hours) * 3600 * 1000).toISOString().replace(/\.\d+Z$/, 'Z'));
    p.set('limit', '200');
    try {
      const r = await api<{ events: SecurityEvent[] }>('GET', `/api/events?${p.toString()}`);
      setEvents(r.events);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    load(initial);
  }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    load(filters);
  };
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setFilters({ ...filters, [k]: e.target.value });

  return (
    <section>
      <header className="page-head">
        <h1>Security events</h1>
      </header>
      <form className="filters card" onSubmit={submit}>
        <input placeholder="Site" value={filters.site} onChange={set('site')} />
        <select value={filters.action} onChange={set('action')}>
          <option value="">Any action</option>
          <option value="blocked">Blocked</option>
          <option value="detected">Detected</option>
        </select>
        <input placeholder="Category (e.g. sqli)" value={filters.category} onChange={set('category')} />
        <input placeholder="Source IP" value={filters.ip} onChange={set('ip')} />
        <input placeholder="Rule ID" value={filters.rule} onChange={set('rule')} />
        <input placeholder="URI contains" value={filters.q} onChange={set('q')} />
        <select value={filters.hours} onChange={set('hours')}>
          <option value="1">Last hour</option>
          <option value="24">Last 24 hours</option>
          <option value="168">Last 7 days</option>
          <option value="720">Last 30 days</option>
        </select>
        <button>Search</button>
      </form>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}
      {events === null ? (
        <p className="muted">Loading…</p>
      ) : events.length === 0 ? (
        <p className="muted">No events match.</p>
      ) : (
        <div className="card table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Site</th>
                <th>Action</th>
                <th>Category</th>
                <th>Source</th>
                <th>Request</th>
                <th>Score</th>
                <th title="Status the client received, and who produced it: waf (refused by the WAF), proxy (origin unreachable) or origin">Status</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <Fragment key={ev.event_id + ev.ts}>
                  <tr className="clickable" onClick={() => setOpen(open === ev.event_id ? null : ev.event_id)}>
                    <td className="nowrap">{fmtTime(ev.ts)}</td>
                    <td>{ev.site}</td>
                    <td>
                      <span className={`badge ${ev.action}`}>{ev.action}</span>
                    </td>
                    <td>{ev.category || '—'}</td>
                    <td className="mono">{ev.src_ip || '—'}</td>
                    <td className="mono truncate" title={ev.uri}>
                      {ev.method} {ev.uri}
                    </td>
                    <td>{ev.anomaly_score ?? '—'}</td>
                    <td className="nowrap">
                      {ev.status ?? '—'} {ev.status_source && <span className="muted small">({ev.status_source})</span>}
                    </td>
                  </tr>
                  {open === ev.event_id && (
                    <tr className="detail-row">
                      <td colSpan={8}>
                        <dl className="kv">
                          <dt>Host</dt>
                          <dd>{ev.host || '—'}</dd>
                          <dt>URI (redacted)</dt>
                          <dd className="mono break">{ev.uri}</dd>
                          <dt>User agent</dt>
                          <dd className="mono break">{ev.user_agent || '—'}</dd>
                          <dt>Event ID (= X-Request-Id of the response)</dt>
                          <dd className="mono">{ev.event_id}</dd>
                        </dl>
                        <table className="compact">
                          <thead>
                            <tr>
                              <th>Rule</th>
                              <th>Message</th>
                              <th>Severity</th>
                              <th>Matched data (redacted)</th>
                            </tr>
                          </thead>
                          <tbody>
                            {(ev.detail.rules ?? []).map((r, i) => (
                              <tr key={i}>
                                <td className="mono">{r.id}</td>
                                <td>{r.msg}</td>
                                <td>{r.severity}</td>
                                <td className="mono break">{r.data || '—'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {can(me, 'events:report') && (
                          <div className="filters">
                            <input placeholder="Why is this legitimate? (optional)" value={notes} onChange={(e) => setNotes(e.target.value)} />
                            <button onClick={() => report(ev)}>Report false positive</button>
                          </div>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
