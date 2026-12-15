import { FormEvent, useEffect, useState } from 'react';
import { api, can, fmtTime, Me } from '../api';

// Controlled automatic response (ADR-0014). Values from the API are rendered as text (escaped).

interface Settings {
  mode: 'off' | 'monitor' | 'enforce';
  block_minutes: number;
  max_blocks_per_hour: number;
  attack_events: number;
  escalate_after: number;
  protected_ranges: string[];
}

interface Action {
  id: number;
  trigger: string;
  cidr: string;
  state: string;
  reason: string;
  created_at: string;
  expires_at: string;
  decided_by: string | null;
  revoked_by: string | null;
}

interface Status {
  settings: Settings;
  actions: Action[];
  limits: { max_prefix_v4: number; max_prefix_v6: number; max_block_minutes: number };
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export default function ResponsePage({ me }: { me: Me }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [form, setForm] = useState<Settings | null>(null);
  const [ranges, setRanges] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const manage = can(me, 'response:manage');

  const load = async () => {
    try {
      const s = await api<Status>('GET', '/api/response/status');
      setStatus(s);
      setForm(s.settings);
      setRanges((s.settings.protected_ranges ?? []).join('\n'));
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

  const act = (a: Action, verb: 'approve' | 'reject' | 'revoke') =>
    run(async () => {
      await api('POST', `/api/response/actions/${a.id}/${verb}`, { reason });
      return `${a.cidr}: ${verb} recorded.`;
    });

  const save = (ev: FormEvent) => {
    ev.preventDefault();
    if (!form) return;
    run(async () => {
      const protected_ranges = ranges.split(/\s+/).filter(Boolean);
      await api('PUT', '/api/response/settings', { ...form, protected_ranges });
      return 'Settings saved.';
    });
  };

  const num = (k: keyof Settings) => (e: { target: { value: string } }) => form && setForm({ ...form, [k]: Number(e.target.value) });

  return (
    <section>
      <header className="page-head">
        <h1>Automatic response</h1>
        {manage && (
          <button onClick={() => run(async () => `Evaluated: ${(await api<{ blocks: number }>('POST', '/api/response/run')).blocks} new blocks.`)}>
            Evaluate now
          </button>
        )}
      </header>
      {status && (
        <p className="muted">
          Mode <strong>{status.settings.mode}</strong>. The engine only ever blocks temporarily: single addresses, or at most a /{status.limits.max_prefix_v4}{' '}
          (IPv4) or /{status.limits.max_prefix_v6} (IPv6) after {status.settings.escalate_after} of its addresses were blocked; at most{' '}
          {status.settings.max_blocks_per_hour} blocks per hour (more wait for approval); never protected ranges, trusted proxies or allowlists.
        </p>
      )}
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      <div className="card table-wrap">
        <h2>Actions</h2>
        {manage && (
          <div className="filters">
            <input placeholder="Reason for approve / reject / revoke (required)" value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
        )}
        {status && status.actions.length === 0 ? (
          <p className="muted">No actions yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Prefix</th>
                <th>Trigger</th>
                <th>State</th>
                <th>Reason</th>
                <th>Created</th>
                <th>Expires</th>
                <th>By</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {status?.actions.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.id}</td>
                  <td className="mono">{a.cidr}</td>
                  <td>{a.trigger}</td>
                  <td>
                    <span className={`badge ${a.state === 'active' ? 'blocked' : 'detected'}`}>{a.state}</span>
                  </td>
                  <td>{a.reason}</td>
                  <td className="nowrap">{fmtTime(a.created_at)}</td>
                  <td className="nowrap">{fmtTime(a.expires_at)}</td>
                  <td>{a.revoked_by ?? a.decided_by ?? 'engine'}</td>
                  <td className="nowrap">
                    {manage && a.state === 'pending' && (
                      <>
                        <button onClick={() => act(a, 'approve')}>Approve</button>{' '}
                        <button className="ghost danger" onClick={() => act(a, 'reject')}>
                          Reject
                        </button>
                      </>
                    )}
                    {manage && a.state === 'active' && (
                      <button className="ghost danger" onClick={() => act(a, 'revoke')}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {form && can(me, 'response:settings') && (
        <form className="card filters" onSubmit={save}>
          <h2>Settings</h2>
          <label>
            Mode{' '}
            <select value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value as Settings['mode'] })}>
              <option value="off">off</option>
              <option value="monitor">monitor (record only)</option>
              <option value="enforce">enforce</option>
            </select>
          </label>
          <label>
            Attack events in 10 min <input type="number" min={2} value={form.attack_events} onChange={num('attack_events')} />
          </label>
          <label>
            Block minutes <input type="number" min={1} max={status?.limits.max_block_minutes} value={form.block_minutes} onChange={num('block_minutes')} />
          </label>
          <label>
            Blocks per hour <input type="number" min={1} value={form.max_blocks_per_hour} onChange={num('max_blocks_per_hour')} />
          </label>
          <label>
            Escalate after <input type="number" min={2} value={form.escalate_after} onChange={num('escalate_after')} />
          </label>
          <label>
            Protected ranges (one per line)
            <textarea rows={3} value={ranges} onChange={(e) => setRanges(e.target.value)} />
          </label>
          <button>Save</button>
        </form>
      )}
    </section>
  );
}
