import { FormEvent, useState } from 'react';
import { api, Me, setCsrf } from '../api';
import { enrolKey, signInWithKey, webAuthnAvailable } from '../webauthn';

interface Props {
  me: Me | null;
  onDone: () => void;
}

// Three steps: password, then the second factor (TOTP or a security key, with enrollment on first
// use), then a forced password change when the account still has its temporary password.
export default function Login({ me, onDone }: Props) {
  const [org, setOrg] = useState('teledata');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [enroll, setEnroll] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const step = !me ? 'password' : !me.mfa_passed ? 'mfa' : 'change';

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const submitPassword = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const r = await api<{ csrf_token: string }>('POST', '/api/auth/login', { org, email, password });
      setCsrf(r.csrf_token);
      setPassword('');
      onDone();
    });
  };

  const startEnroll = () =>
    run(async () => {
      setEnroll(await api<{ secret: string; otpauth_uri: string }>('POST', '/api/auth/mfa/enroll'));
    });

  const submitCode = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api('POST', '/api/auth/mfa/verify', { code: code.trim() });
      setCode('');
      onDone();
    });
  };

  const keys = webAuthnAvailable() && !!me?.factors?.webauthn;
  const useKey = () =>
    run(async () => {
      await signInWithKey();
      onDone();
    });
  const enrolFirstKey = () =>
    run(async () => {
      await enrolKey('security key');
      onDone();
    });

  const submitChange = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api('POST', '/api/auth/password', { current, new: next });
      onDone();
    });
  };

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div className="brand big">
          <span className="brand-mark">◆</span> WAF Teledata
        </div>
        {step === 'password' && (
          <form onSubmit={submitPassword}>
            <h2>Sign in</h2>
            <label>
              Organization
              <input value={org} onChange={(e) => setOrg(e.target.value)} autoComplete="organization" required />
            </label>
            <label>
              Email
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
            </label>
            <label>
              Password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
            </label>
            <button disabled={busy}>Continue</button>
          </form>
        )}
        {step === 'mfa' && (
          <form onSubmit={submitCode}>
            <h2>Two-factor authentication</h2>
            {!me?.mfa_enrolled && !enroll && (
              <>
                <p className="muted">Every account must use a second factor: an authenticator app (TOTP) or a security key. Set one up now.</p>
                <button type="button" onClick={startEnroll} disabled={busy}>
                  Set up authenticator
                </button>
                {keys && (
                  <button type="button" className="ghost" onClick={enrolFirstKey} disabled={busy}>
                    Use a security key instead
                  </button>
                )}
              </>
            )}
            {me?.mfa_enrolled && keys && (me.factors?.security_keys ?? 0) > 0 && (
              <button type="button" onClick={useKey} disabled={busy}>
                Use my security key
              </button>
            )}
            {enroll && (
              <div className="enroll">
                <p className="muted">Add this account to your authenticator app with the secret key below, then enter the 6-digit code.</p>
                <code className="secret">{enroll.secret.replace(/(.{4})/g, '$1 ').trim()}</code>
                <details>
                  <summary>otpauth URI</summary>
                  <code className="uri">{enroll.otpauth_uri}</code>
                </details>
              </div>
            )}
            {((me?.mfa_enrolled && me.factors?.totp !== false) || enroll) && (
              <>
                <label>
                  6-digit code
                  <input inputMode="numeric" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required />
                </label>
                <button disabled={busy}>Verify</button>
              </>
            )}
          </form>
        )}
        {step === 'change' && (
          <form onSubmit={submitChange}>
            <h2>Choose a new password</h2>
            <p className="muted">Your account still uses a temporary password. Choose one with at least 12 characters.</p>
            <label>
              Current password
              <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
            </label>
            <label>
              New password
              <input type="password" value={next} minLength={12} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required />
            </label>
            <button disabled={busy}>Save password</button>
          </form>
        )}
        {error && <div className="error">{error}</div>}
      </div>
    </div>
  );
}
