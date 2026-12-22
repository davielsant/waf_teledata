import { useEffect, useState } from 'react';
import { api, fmtTime, Me } from '../api';
import { enrolKey, webAuthnAvailable } from '../webauthn';

interface Key {
  id: number;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

// The signed-in user's own second factors: security keys and passkeys next to TOTP (ADR-0020).
export default function AccountPage({ me }: { me: Me }) {
  const [keys, setKeys] = useState<Key[]>([]);
  const [configured, setConfigured] = useState(true);
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = async () => {
    try {
      const r = await api<{ keys: Key[]; configured: boolean }>('GET', '/api/auth/webauthn/keys');
      setKeys(r.keys);
      setConfigured(r.configured);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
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
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <section>
      <header className="page-head">
        <h1>My account</h1>
      </header>
      <p className="muted">
        {me.email}. Second factors: {me.factors?.totp ? 'authenticator app (TOTP)' : 'no authenticator app'}
        {keys.length > 0 && `, ${keys.length} security key${keys.length > 1 ? 's' : ''}`}.
      </p>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}
      <div className="card">
        <h2>Security keys and passkeys</h2>
        {!configured && <p className="muted">Security keys are not configured on this installation (WEBAUTHN_RP_ID).</p>}
        {configured && !webAuthnAvailable() && (
          <p className="muted">This browser cannot use security keys here: they need HTTPS, or the dashboard opened as http://localhost.</p>
        )}
        <table className="compact">
          <thead>
            <tr>
              <th>Name</th>
              <th>Added</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.id}>
                <td>{k.name}</td>
                <td>{fmtTime(k.created_at)}</td>
                <td>{fmtTime(k.last_used_at)}</td>
                <td>
                  <button className="ghost danger" onClick={() => run(async () => (await api('DELETE', `/api/auth/webauthn/keys/${k.id}`), `Key "${k.name}" removed.`))}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {configured && webAuthnAvailable() && (
          <div className="filters">
            <input placeholder="Name, e.g. office key" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />
            <button disabled={!name.trim()} onClick={() => run(async () => (await enrolKey(name.trim()), setName(''), 'Key added.'))}>
              Add a security key
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
