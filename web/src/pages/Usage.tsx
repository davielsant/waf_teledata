import { useEffect, useState } from 'react';
import { api } from '../api';

interface UsageRow {
  day: string;
  site: string;
  requests: number;
  blocked: number;
  detected: number;
  refused_site: number;
  refused_org: number;
  refused_node: number;
  mean_wait_ms: number;
  peak_inflight: number;
  inspect_limit: number;
  events_dropped: number;
  spool_pct: number;
}

// Requests counted by the proxies (one record per site and minute) and security events, per day.
// Only collected data is shown: a day without records is simply absent.
export default function UsagePage() {
  const [days, setDays] = useState(30);
  const [rows, setRows] = useState<UsageRow[] | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    setRows(null);
    api<{ usage: UsageRow[] }>('GET', `/api/usage?days=${days}`)
      .then((r) => setRows(r.usage ?? []))
      .catch((e) => setError(String(e.message ?? e)));
  }, [days]);

  const total = (rows ?? []).reduce((a, r) => ({ requests: a.requests + r.requests, blocked: a.blocked + r.blocked, detected: a.detected + r.detected }), {
    requests: 0,
    blocked: 0,
    detected: 0,
  });

  return (
    <section>
      <header className="page-head">
        <h1>Usage</h1>
        <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[7, 30, 90].map((d) => (
            <option key={d} value={d}>
              Last {d} days
            </option>
          ))}
        </select>
      </header>
      {error && <div className="error">{error}</div>}
      {rows === null ? (
        <p className="muted">Loading…</p>
      ) : rows.length === 0 ? (
        <p className="muted">No usage recorded in this period.</p>
      ) : (
        <>
          <div className="card">
            <p>
              Requests: <strong>{total.requests.toLocaleString()}</strong> · Blocked: <strong>{total.blocked.toLocaleString()}</strong> · Detected:{' '}
              <strong>{total.detected.toLocaleString()}</strong>
            </p>
          </div>
          <div className="card table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Day (UTC)</th>
                  <th>Site</th>
                  <th>Requests</th>
                  <th>Blocked</th>
                  <th>Detected</th>
                  <th title="Refused because inspection was saturated (site / organization / node bound)">Refused (site/org/node)</th>
                  <th title="Mean time a request waited for an inspection slot">Mean wait</th>
                  <th title="Most requests in inspection at once, against the site's limit">Peak / limit</th>
                  <th title="Security events dropped by the proxy (buffer or spool full), and the fullest spool seen">Events dropped</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.day + r.site}>
                    <td className="nowrap">{r.day}</td>
                    <td>{r.site}</td>
                    <td>{r.requests.toLocaleString()}</td>
                    <td>{r.blocked.toLocaleString()}</td>
                    <td>{r.detected.toLocaleString()}</td>
                    <td className={r.refused_site + r.refused_org + r.refused_node > 0 ? 'danger-text' : ''}>
                      {r.refused_site} / {r.refused_org} / {r.refused_node}
                    </td>
                    <td>{r.mean_wait_ms.toFixed(1)} ms</td>
                    <td>
                      {r.inspect_limit > 0 ? `${r.peak_inflight} / ${r.inspect_limit}` : '—'}
                    </td>
                    <td className={r.events_dropped > 0 ? 'danger-text' : ''}>
                      {r.events_dropped.toLocaleString()} {r.spool_pct > 0 && <span className="muted small">(spool {r.spool_pct} %)</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
