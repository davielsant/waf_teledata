// Minimal client for the dashboard API. The session lives in an HttpOnly cookie; the CSRF token is
// kept in memory only and sent on every state-changing request.

let csrfToken = '';

export function setCsrf(token: string) {
  csrfToken = token;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
  });
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const msg = data && typeof data === 'object' && 'error' in data ? String((data as { error: unknown }).error) : res.statusText;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export interface Me {
  user_id: string;
  email: string;
  org_id: string;
  roles: string[];
  permissions: string[];
  mfa_enrolled: boolean;
  mfa_passed: boolean;
  must_change_password: boolean;
  csrf_token: string;
  // Second factors of the user (ADR-0020): TOTP, security keys, and whether keys are configured.
  factors?: { totp: boolean; security_keys: number; webauthn: boolean };
}

export interface Count {
  key: string;
  count: number;
}

export interface BundleState {
  available: boolean;
  current?: string;
  last_good?: string;
  history?: { time: string; version: string; action: string; reason?: string }[];
}

export interface Overview {
  hours: number;
  by_action: Count[];
  by_category: Count[];
  by_site: Count[];
  top_ips: Count[];
  timeline: Count[];
  sites: number;
  sites_blocking: number;
  bundle: BundleState;
  // Sites near or at their inspection limit in the last 15 minutes (L-018).
  load_alerts?: LoadAlert[];
}

export interface LoadAlert {
  site: string;
  refused: number;
  peak_inflight: number;
  inspect_limit: number;
  events_dropped?: number;
  spool_pct?: number;
}

export interface Rule {
  id: number;
  msg: string;
  severity: string;
  data?: string;
  tags?: string[];
}

export interface SecurityEvent {
  ts: string;
  event_id: string;
  site: string;
  host: string;
  src_ip: string;
  method: string;
  uri: string;
  status: number | null;
  // Where status came from (L-023): waf, proxy or origin; null when unknown.
  status_source: string | null;
  action: string;
  severity: string;
  anomaly_score: number | null;
  rule_ids: number[];
  category: string;
  user_agent: string;
  detail: { rules?: Rule[] };
}

export interface Exclusion {
  rule_id: number;
  target?: string;
  path_prefix?: string;
  note: string;
}

export interface SiteConfig {
  name: string;
  hosts: string[];
  origin: { url: string; tls_server_name?: string; tls_insecure_skip_verify?: boolean };
  mode: 'block' | 'detect' | 'maintenance';
  paranoia_level: number;
  tls: 'acme' | 'internal';
  max_body_bytes: number;
  max_args: number;
  inspect_max: number;
  probe_path: string;
  allowed_methods?: string[];
  exclusions?: Exclusion[];
  // Injections split across adjacent JSON fields (L-017): log (default), block or off.
  json_cross_field?: 'log' | 'block' | 'off';
  // Response body inspection (CRS 950-956, L-014): off unless enabled.
  response_inspection?: { enabled: boolean; max_bytes?: number; mime_types?: string[] };
  // Security headers added to every response, fingerprinting headers removed (L-048).
  response_headers?: { set?: Record<string, string>; override?: boolean; remove?: string[] };
  // Behavioural policy (Phase 5): validated by the server.
  rate_limits?: unknown[];
  login_protection?: unknown[];
  bot?: unknown;
  traffic_baseline?: unknown;
  // API schema validation (Phase 7): OpenAPI documents per path prefix.
  api_security?: unknown;
  // WebSocket message inspection (Phase 10, L-004).
  websocket?: unknown;
}

export const BEHAVIOUR_KEYS = ['rate_limits', 'login_protection', 'bot', 'traffic_baseline', 'api_security', 'websocket'] as const;

export interface SiteRow {
  name: string;
  status: string;
  config: SiteConfig;
  updated_at: string | null;
  // false: saved changes not yet published (nodes run the last published configuration).
  published: boolean;
  published_at: string | null;
}

export interface UserRow {
  id: string;
  email: string;
  display_name: string;
  status: string;
  mfa_enrolled: boolean;
  must_change_password: boolean;
  last_login_at: string | null;
  roles: string[];
}

export interface AuditRow {
  id: number;
  ts: string;
  actor_type: string;
  actor_email: string;
  action: string;
  object_type: string;
  object_id: string;
  detail: Record<string, unknown>;
  ip: string;
}

export const can = (me: Me | null, perm: string) => !!me && me.permissions.includes(perm);

export const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : '—');
