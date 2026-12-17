import { useEffect, useState } from 'react';
import { api, Count, fmtTime, Overview } from '../api';

function Bars({ data, empty }: { data: Count[]; empty: string }) {
  if (!data.length) return <p className="muted">{empty}</p>;
  const max = Math.max(...data.map((d) => d.count));
  return (
    <ul className="bars">
      {data.map((d) => (
        <li key={d.key}>
          <span className="bar-label" title={d.key}>
            {d.key}
          </span>
          <span className="bar-track">
            <span className="bar-fill" style={{ width: `${(d.count / max) * 100}%` }} />
          </span>
          <span className="bar-value">{d.count.toLocaleString()}</span>
        </li>
      ))}
    </ul>
  );
}

export default function OverviewPage() {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    const load = () =>
      api<Overview>('GET', `/api/overview?hours=${hours}`)
        .then((d) => live && (setData(d), setError('')))
        .catch((e) => live && setError(String(e.message ?? e)));
    load();
    const t = window.setInterval(load, 30000);
    return () => {
      live = false;
      window.clearInterval(t);
    };
  }, [hours]);

  if (error) return <div className="error">{error}</div>;
  if (!data) return <p className="muted">Loading…</p>;
  const total = data.by_action.reduce((a, b) => a + b.count, 0);
  const blocked = data.by_action.find((a) => a.key === 'blocked')?.count ?? 0;
  const detected = data.by_action.find((a) => a.key === 'detected')?.count ?? 0;
  const maxT = Math.max(1, ...data.timeline.map((t) => t.count));

  return (
    <section>
      <header className="page-head">
        <h1>Overview</h1>
        <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          <option value={1}>Last hour</option>
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </select>
      </header>
      {data.load_alerts?.map((a) => (
        <div key={a.site} className={a.refused > 0 || (a.events_dropped ?? 0) > 0 ? 'error' : 'notice'}>
          {(a.events_dropped ?? 0) > 0 && `Site ${a.site}: ${a.events_dropped} security events dropped in the last 15 minutes (event buffer or spool full). Check the ingestor and the spool volume. `}
          {(a.spool_pct ?? 0) >= 80 && `Event spool ${a.spool_pct} % full: events will be dropped when it is full. `}
          {a.refused > 0
            ? `Site ${a.site}: ${a.refused.toLocaleString()} requests refused in the last 15 minutes because inspection was saturated (peak ${a.peak_inflight} of ${a.inspect_limit}). Review Usage and the site's limits.`
            : a.inspect_limit > 0 && a.peak_inflight * 5 >= a.inspect_limit * 4
              ? `Site ${a.site} reached ${a.peak_inflight} of its ${a.inspect_limit} concurrent inspections in the last 15 minutes: close to refusing requests.`
              : ''}
        </div>
      ))}
      <div className="tiles">
        <div className="tile">
          <div className="tile-label">Security events</div>
          <div className="tile-value">{total.toLocaleString()}</div>
        </div>
        <div className="tile danger">
          <div className="tile-label">Blocked</div>
          <div className="tile-value">{blocked.toLocaleString()}</div>
        </div>
        <div className="tile warn">
          <div className="tile-label">Detected only</div>
          <div className="tile-value">{detected.toLocaleString()}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Protected sites</div>
          <div className="tile-value">
            {data.sites} <small>({data.sites_blocking} blocking)</small>
          </div>
        </div>
        <div className={`tile ${data.bundle.available ? 'ok' : 'warn'}`}>
          <div className="tile-label">Active configuration</div>
          <div className="tile-value mono small">{data.bundle.available ? data.bundle.current || 'fail-closed bootstrap' : 'unknown'}</div>
        </div>
      </div>
      <div className="card">
        <h3>Events per hour (UTC)</h3>
        {data.timeline.length ? (
          <div className="timeline">
            {data.timeline.map((t) => (
              <div key={t.key} className="tl-col" title={`${t.key}: ${t.count}`}>
                <div className="tl-bar" style={{ height: `${(t.count / maxT) * 100}%` }} />
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">No events in this period.</p>
        )}
      </div>
      <div className="grid2">
        <div className="card">
          <h3>Attack categories</h3>
          <Bars data={data.by_category} empty="No events." />
        </div>
        <div className="card">
          <h3>Events by site</h3>
          <Bars data={data.by_site} empty="No events." />
        </div>
        <div className="card">
          <h3>Most active source addresses</h3>
          <Bars data={data.top_ips} empty="No events." />
        </div>
        <div className="card">
          <h3>Configuration history</h3>
          {data.bundle.history?.length ? (
            <table className="compact">
              <tbody>
                {data.bundle.history.slice(0, 8).map((h, i) => (
                  <tr key={i}>
                    <td>{fmtTime(h.time)}</td>
                    <td className="mono">{h.version}</td>
                    <td>
                      <span className={`badge ${h.action}`}>{h.action}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted">No bundle applied yet.</p>
          )}
        </div>
      </div>
    </section>
  );
}
