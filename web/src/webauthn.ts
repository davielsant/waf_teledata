// WebAuthn ceremonies in the browser (ADR-0020). The server sends and expects binary fields as
// base64url strings; navigator.credentials works with ArrayBuffers.
import { api } from './api';

const toBuf = (s: string): ArrayBuffer => {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
};

const toB64 = (b: ArrayBuffer | null): string | undefined => {
  if (!b) return undefined;
  let bin = '';
  for (const x of new Uint8Array(b)) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

interface Descriptor {
  id: string;
  type: 'public-key';
  transports?: AuthenticatorTransport[];
}

export const webAuthnAvailable = () => typeof window !== 'undefined' && !!window.PublicKeyCredential && window.isSecureContext;

// enrolKey adds a security key to the signed-in user (or enrols it as the first factor).
export async function enrolKey(name: string): Promise<{ must_change_password: boolean }> {
  const opt = await api<{ publicKey: Record<string, unknown> }>('POST', '/api/auth/webauthn/register/begin');
  const pk = opt.publicKey as Record<string, unknown> & { challenge: string; user: { id: string }; excludeCredentials?: Descriptor[] };
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: toBuf(pk.challenge),
      user: { ...(pk.user as unknown as PublicKeyCredentialUserEntity), id: toBuf(pk.user.id) },
      excludeCredentials: (pk.excludeCredentials ?? []).map((c) => ({ ...c, id: toBuf(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('no key was registered');
  const r = cred.response as AuthenticatorAttestationResponse;
  return api('POST', '/api/auth/webauthn/register/finish', {
    name,
    credential: {
      id: cred.id,
      rawId: toB64(cred.rawId),
      type: cred.type,
      response: { clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject), transports: r.getTransports?.() ?? [] },
    },
  });
}

// signInWithKey answers the second-factor challenge with one of the user's keys.
export async function signInWithKey(): Promise<{ must_change_password: boolean }> {
  const opt = await api<{ publicKey: Record<string, unknown> }>('POST', '/api/auth/webauthn/login/begin');
  const pk = opt.publicKey as Record<string, unknown> & { challenge: string; allowCredentials?: Descriptor[] };
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: toBuf(pk.challenge),
      allowCredentials: (pk.allowCredentials ?? []).map((c) => ({ ...c, id: toBuf(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('no key answered');
  const r = cred.response as AuthenticatorAssertionResponse;
  return api('POST', '/api/auth/webauthn/login/finish', {
    id: cred.id,
    rawId: toB64(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toB64(r.clientDataJSON),
      authenticatorData: toB64(r.authenticatorData),
      signature: toB64(r.signature),
      userHandle: toB64(r.userHandle),
    },
  });
}
