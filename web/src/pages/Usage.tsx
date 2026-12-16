import { useEffect, useState } from 'react';
import { api } from '../api';

interface UsageRow {
  day: string;
  site: string;
  requests: number;
  blocked: number;
  detected: number;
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
