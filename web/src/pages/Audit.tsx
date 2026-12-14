import { useEffect, useState } from 'react';
import { api, AuditRow, fmtTime } from '../api';

interface VerifyResult {
  records: number;
  ok: boolean;
  broken_at?: number;
  reason?: string;
}

export default function AuditPage() {
  const [rows, setRows] = useState<AuditRow[] | null>(null);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [error, setError] = useState('');

  const load = () =>
    api<{ records: AuditRow[] }>('GET', '/api/audit')
      .then((r) => setRows(r.records))
      .catch((e) => setError(String(e.message ?? e)));
  useEffect(() => {
    load();
  }, []);

  const runVerify = async () => {
    setError('');
    try {
      setVerify(await api<VerifyResult>('GET', '/api/audit/verify'));
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <section>
      <header className="page-head">
        <h1>Audit log</h1>
        <button onClick={runVerify}>Verify hash chain</button>
      </header>
      {verify && (
        <div className={verify.ok ? 'notice' : 'error'}>
          {verify.ok
            ? `Chain intact: ${verify.records} records verified.`
            : `Chain broken at record ${verify.broken_at ?? '—'}: ${verify.reason}. Treat the log as tampered and investigate.`}
        </div>
      )}
      {error && <div className="error">{error}</div>}
      {rows && (
        <div className="card table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Object</th>
                <th>Details</th>
                <th>Address</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td>
                  <td className="nowrap">{fmtTime(r.ts)}</td>
                  <td>{r.actor_email || r.actor_type}</td>
                  <td>
                    <span className="mono">{r.action}</span>
                  </td>
                  <td className="mono">
                    {r.object_type}
                    {r.object_id ? `:${r.object_id}` : ''}
                  </td>
                  <td className="mono truncate" title={JSON.stringify(r.detail)}>
                    {Object.keys(r.detail).length ? JSON.stringify(r.detail) : '—'}
                  </td>
                  <td className="mono">{r.ip || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
