import { FormEvent, useEffect, useState } from 'react';
import { api, fmtTime, Me, UserRow } from '../api';

const ROLES = ['admin', 'operator', 'analyst', 'viewer'];

export default function UsersPage({ me }: { me: Me }) {
  const [users, setUsers] = useState<UserRow[] | null>(null);
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [roles, setRoles] = useState<string[]>(['viewer']);
  const [created, setCreated] = useState<{ email: string; password: string } | null>(null);
  const [error, setError] = useState('');

  const load = () =>
    api<{ users: UserRow[] }>('GET', '/api/users')
      .then((r) => setUsers(r.users))
      .catch((e) => setError(String(e.message ?? e)));
  useEffect(() => {
    load();
  }, []);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const r = await api<{ temporary_password: string }>('POST', '/api/users', { email, display_name: name, roles });
      setCreated({ email, password: r.temporary_password });
      setEmail('');
      setName('');
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  // Administrator recovery (ADR-0020): new temporary password and/or second factors removed.
  const reset = async (u: UserRow, what: { password: boolean; mfa: boolean }) => {
    const reason = window.prompt(`Reason for resetting ${u.email} (recorded in the audit log)`);
    if (!reason) return;
    setError('');
    try {
      const r = await api<{ temporary_password?: string }>('POST', `/api/users/${u.id}/reset`, { ...what, reason });
      if (r.temporary_password) setCreated({ email: u.email, password: r.temporary_password });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const update = async (u: UserRow, patch: Partial<Pick<UserRow, 'roles' | 'status'>>) => {
    setError('');
    try {
      await api('PUT', `/api/users/${u.id}`, { roles: patch.roles ?? u.roles, status: patch.status ?? u.status });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <section>
      <header className="page-head">
        <h1>Users</h1>
      </header>
      <form className="card filters" onSubmit={create}>
        <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <input placeholder="Display name" value={name} onChange={(e) => setName(e.target.value)} />
        {ROLES.map((r) => (
          <label key={r} className="check">
            <input type="checkbox" checked={roles.includes(r)} onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))} />
            {r}
          </label>
        ))}
        <button>Create user</button>
      </form>
      {created && (
        <div className="notice">
          Temporary password for {created.email} (shown once; it must be changed at first sign-in, and MFA is enrolled then):{' '}
          <code>{created.password}</code>
        </div>
      )}
      {error && <div className="error">{error}</div>}
      {users && (
        <div className="card table-wrap">
          <table>
            <thead>
              <tr>
                <th>Email</th>
                <th>Name</th>
                <th>Roles</th>
                <th>MFA</th>
                <th>Status</th>
                <th>Last sign-in</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>{u.email}</td>
                  <td>{u.display_name || '—'}</td>
                  <td>
                    {ROLES.map((r) => (
                      <label key={r} className="check small">
                        <input
                          type="checkbox"
                          checked={u.roles.includes(r)}
                          disabled={u.id === me.user_id && r === 'admin'}
                          onChange={(e) => {
                            const next = e.target.checked ? [...u.roles, r] : u.roles.filter((x) => x !== r);
                            if (next.length) update(u, { roles: next });
                          }}
                        />
                        {r}
                      </label>
                    ))}
                  </td>
                  <td>{u.mfa_enrolled ? 'enrolled' : 'pending'}</td>
                  <td>
                    <span className={`badge ${u.status}`}>{u.status}</span>
                  </td>
                  <td className="nowrap">{fmtTime(u.last_login_at)}</td>
                  <td>
                    {u.id !== me.user_id && (
                      <button className="ghost" onClick={() => update(u, { status: u.status === 'active' ? 'disabled' : 'active' })}>
                        {u.status === 'active' ? 'Disable' : 'Enable'}
                      </button>
                    )}
                    {u.id !== me.user_id && (
                      <>
                        <button className="ghost" onClick={() => reset(u, { password: true, mfa: false })}>
                          Reset password
                        </button>
                        <button className="ghost" onClick={() => reset(u, { password: false, mfa: true })}>
                          Reset second factors
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
