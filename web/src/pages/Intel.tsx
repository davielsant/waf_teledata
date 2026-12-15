import { FormEvent, useEffect, useState } from 'react';
import { api, can, fmtTime, Me } from '../api';

interface Source {
  name: string;
  kind: string;
  format: string;
  url: string | null;
  reliability: number;
  enabled: boolean;
  interval_seconds: number;
  ttl_seconds: number;
  terms: string;
  builtin: boolean;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_count: number | null;
  active: number;
}

interface Status {
  sources: Source[];
  snapshot: { version: string; created_at: string; entries: number; blocks: number; scores: number; allows: number } | null;
  agent: { available: boolean; current?: string; entries?: number; history?: { time: string; version: string; action: string; reason?: string }[] };
  block_threshold: number;
}

interface Entry {
  id: number;
  cidr: string;
  action: 'block' | 'allow';
  note: string | null;
  created_at: string;
  expires_at: string;
  active: boolean;
}

interface Lookup {
  ip: string;
  matches: { cidr: string; source: string; kind: string; reliability: number; expires_at: string; active: boolean }[];
  verdict: { action: string; score: number; cidr: string; sources: string[] | null };
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export default function IntelPage({ me }: { me: Me }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [ip, setIp] = useState('');
  const [lookup, setLookup] = useState<Lookup | null>(null);
  const [form, setForm] = useState({ cidr: '', action: 'block', ttl_minutes: 1440, note: '' });
  const manage = can(me, 'intel:manage');
  const sources = can(me, 'intel:sources');

  const load = async () => {
    try {
      setStatus(await api<Status>('GET', '/api/intel/status'));
      setEntries((await api<{ entries: Entry[] }>('GET', '/api/intel/entries')).entries ?? []);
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

  const doLookup = (ev: FormEvent) => {
    ev.preventDefault();
    run(async () => {
      setLookup(await api<Lookup>('GET', `/api/intel/lookup?ip=${encodeURIComponent(ip.trim())}`));
      return '';
    });
  };

  const addEntry = (ev: FormEvent) => {
    ev.preventDefault();
    run(async () => {
      const r = await api<{ cidr: string; snapshot: { version: string } }>('POST', '/api/intel/entries', form);
      setForm({ ...form, cidr: '', note: '' });
      return `${form.action === 'block' ? 'Block' : 'Allow'} entry for ${r.cidr} saved; snapshot ${r.snapshot?.version ?? '—'}.`;
    });
  };

  const removeEntry = (e: Entry) =>
    run(async () => {
      await api('DELETE', `/api/intel/entries/${e.id}`);
      return `Entry ${e.cidr} removed.`;
    });

  const toggle = (s: Source) =>
    run(async () => {
      await api('PUT', `/api/intel/sources/${encodeURIComponent(s.name)}`, { enabled: !s.enabled });
      return `${s.name} ${s.enabled ? 'disabled' : 'enabled'}.`;
    });

  const publish = () =>
    run(async () => {
      const r = await api<{ version: string; entries: number }>('POST', '/api/intel/publish');
      return `Snapshot ${r.version} published (${r.entries} entries).`;
    });

  const agentCurrent = status?.agent.available ? status.agent.current : undefined;
  const inSync = status?.snapshot && agentCurrent === status.snapshot.version;

  return (
    <section>
      <header className="page-head">
        <h1>Threat intelligence</h1>
        {manage && <button onClick={publish}>Publish snapshot now</button>}
      </header>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {status && (
        <div className="tiles">
          <div className="tile">
            <div className="tile-label">Snapshot</div>
            <div className="tile-value small">{status.snapshot?.version ?? 'none yet'}</div>
          </div>
          <div className="tile danger">
            <div className="tile-label">Blocking entries</div>
            <div className="tile-value">{status.snapshot?.blocks ?? 0}</div>
          </div>
          <div className="tile warn">
            <div className="tile-label">Scoring entries</div>
            <div className="tile-value">{status.snapshot?.scores ?? 0}</div>
          </div>
          <div className={`tile ${inSync ? 'ok' : 'warn'}`}>
            <div className="tile-label">Applied by the WAF node</div>
            <div className="tile-value small">{agentCurrent ?? 'not reported'}</div>
          </div>
        </div>
      )}

      <div className="card">
        <h3>Look up an address</h3>
        <form className="filters" onSubmit={doLookup}>
          <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.7" aria-label="IP address" />
          <button type="submit">Look up</button>
        </form>
        {lookup && (
          <>
            <p>
              Verdict for <span className="mono">{lookup.ip}</span>:{' '}
              <span className={`badge ${lookup.verdict.action === 'block' ? 'blocked' : lookup.verdict.action === 'score' ? 'detected' : 'active'}`}>
                {lookup.verdict.action || 'not listed'}
                {lookup.verdict.action === 'score' ? ` ${lookup.verdict.score}` : ''}
              </span>{' '}
              {lookup.verdict.cidr && <span className="mono small">({lookup.verdict.cidr})</span>}
            </p>
            {(lookup.matches ?? []).length > 0 && (
              <table className="compact">
                <thead>
                  <tr>
                    <th>Prefix</th>
                    <th>Source</th>
                    <th>Reliability</th>
                    <th>Expires</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody>
                  {lookup.matches.map((m, i) => (
                    <tr key={i}>
                      <td className="mono">{m.cidr}</td>
                      <td>{m.source}</td>
                      <td>{m.reliability.toFixed(2)}</td>
                      <td className="nowrap">{fmtTime(m.expires_at)}</td>
                      <td>{m.active ? 'active' : 'expired / disabled'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </div>

      <div className="card">
        <h3>Manual entries</h3>
        {manage && (
          <form className="filters" onSubmit={addEntry}>
            <input value={form.cidr} onChange={(e) => setForm({ ...form, cidr: e.target.value })} placeholder="198.51.100.0/24" aria-label="Address or prefix" />
            <select value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })} aria-label="Action">
              <option value="block">block</option>
              <option value="allow">allow (never block)</option>
            </select>
            <select value={form.ttl_minutes} onChange={(e) => setForm({ ...form, ttl_minutes: Number(e.target.value) })} aria-label="Duration">
              <option value={60}>1 hour</option>
              <option value={1440}>1 day</option>
              <option value={10080}>7 days</option>
              <option value={43200}>30 days</option>
            </select>
            <input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="reason (required)" aria-label="Reason" />
            <button type="submit">Add</button>
          </form>
        )}
        <table className="compact">
          <thead>
            <tr>
              <th>Prefix</th>
              <th>Action</th>
              <th>Reason</th>
              <th>Added</th>
              <th>Expires</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.id}>
                <td className="mono">{e.cidr}</td>
                <td>
                  <span className={`badge ${e.action === 'block' ? 'blocked' : 'active'}`}>{e.action}</span>
                </td>
                <td>{e.note ?? '—'}</td>
                <td className="nowrap">{fmtTime(e.created_at)}</td>
                <td className="nowrap">{e.active ? fmtTime(e.expires_at) : 'expired'}</td>
                <td>{manage && e.active && <button className="ghost danger" onClick={() => removeEntry(e)}>Remove</button>}</td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  No manual entries.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {status && (
        <div className="card table-wrap">
          <h3>Sources</h3>
          <p className="muted small">
            A source with reliability ≥ {status.block_threshold.toFixed(2)} blocks on its own; below that, an address is blocked only when two or more
            sources list it. Allow sources and manual allow entries always win.
          </p>
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>Kind</th>
                <th>Reliability</th>
                <th>Active entries</th>
                <th>Last success</th>
                <th>Last error</th>
                <th>Terms</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {status.sources.map((s) => (
                <tr key={s.name}>
                  <td>
                    {s.name} {!s.enabled && <span className="badge disabled">disabled</span>}
                  </td>
                  <td>{s.kind}</td>
                  <td>{s.reliability.toFixed(2)}</td>
                  <td>{s.active}</td>
                  <td className="nowrap">{fmtTime(s.last_success_at)}</td>
                  <td className="small">{s.last_error ?? '—'}</td>
                  <td className="small">{s.terms}</td>
                  <td>
                    {sources && !s.name.startsWith('manual') && (
                      <button className="ghost" onClick={() => toggle(s)}>
                        {s.enabled ? 'Disable' : 'Enable'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">
            Spamhaus DROP data © The Spamhaus Project, used under its DROP terms. Tor exit addresses come from the Tor Project's public list, fetched
            live by this installation.
          </p>
        </div>
      )}
    </section>
  );
}
