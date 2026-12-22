import { FormEvent, useEffect, useState } from 'react';
import { api, BEHAVIOUR_KEYS, BundleState, can, Exclusion, fmtTime, Me, SiteConfig, SiteRow } from '../api';

const behaviourOf = (s: SiteConfig) => {
  const out: Record<string, unknown> = {};
  for (const k of BEHAVIOUR_KEYS) if (s[k] !== undefined) out[k] = s[k];
  return JSON.stringify(out, null, 2);
};

const METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'];

const blank: SiteConfig = {
  name: '',
  hosts: [],
  origin: { url: 'http://' },
  mode: 'detect',
  paranoia_level: 1,
  tls: 'acme',
  max_body_bytes: 1048576,
  max_args: 1000,
  inspect_max: 16,
  probe_path: '/',
  allowed_methods: [],
  exclusions: [],
};

// The policy the server also documents as a starting point (sitecfg.RecommendedHeaders).
const RECOMMENDED_HEADERS = {
  set: {
    'Strict-Transport-Security': 'max-age=31536000',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Cross-Origin-Resource-Policy': 'same-site',
  },
  remove: ['Server', 'X-Powered-By'],
};

function Editor({ initial, isNew, onSaved, onCancel }: { initial: SiteConfig; isNew: boolean; onSaved: () => void; onCancel: () => void }) {
  const [s, setS] = useState<SiteConfig>({ ...blank, ...initial, origin: { ...initial.origin } });
  const [hosts, setHosts] = useState(initial.hosts.join(', '));
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [behaviour, setBehaviour] = useState(behaviourOf(initial));
  const [headers, setHeaders] = useState(initial.response_headers ? JSON.stringify(initial.response_headers, null, 2) : '');
  const upd = (patch: Partial<SiteConfig>) => setS({ ...s, ...patch });
  const exclusions = s.exclusions ?? [];
  const setExcl = (i: number, patch: Partial<Exclusion>) => upd({ exclusions: exclusions.map((x, j) => (j === i ? { ...x, ...patch } : x)) });

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    let policy: Record<string, unknown> = {};
    try {
      policy = behaviour.trim() ? JSON.parse(behaviour) : {};
      if (typeof policy !== 'object' || policy === null || Array.isArray(policy)) throw new Error('an object is expected');
      for (const k of Object.keys(policy)) if (!(BEHAVIOUR_KEYS as readonly string[]).includes(k)) throw new Error(`unknown key ${k}`);
    } catch (err) {
      setError(`Behaviour policy: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    let responseHeaders: SiteConfig['response_headers'];
    try {
      responseHeaders = headers.trim() ? JSON.parse(headers) : undefined;
    } catch (err) {
      setError(`Security headers: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    setBusy(true);
    const base: SiteConfig = { ...s };
    for (const k of BEHAVIOUR_KEYS) delete base[k];
    const body: SiteConfig = {
      ...base,
      ...policy,
      ...s,
      hosts: hosts.split(',').map((h) => h.trim()).filter(Boolean),
      response_headers: responseHeaders,
      allowed_methods: s.allowed_methods && s.allowed_methods.length ? s.allowed_methods : undefined,
      exclusions: exclusions.length
        ? exclusions.map((x) => ({ rule_id: Number(x.rule_id), note: x.note, ...(x.target ? { target: x.target } : {}), ...(x.path_prefix ? { path_prefix: x.path_prefix } : {}) }))
        : undefined,
    };
    try {
      await api(isNew ? 'POST' : 'PUT', isNew ? '/api/sites' : `/api/sites/${encodeURIComponent(s.name)}`, body);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card editor" onSubmit={save}>
      <h3>{isNew ? 'New protected site' : `Edit ${s.name}`}</h3>
      <div className="form-grid">
        <label>
          Name
          <input value={s.name} disabled={!isNew} onChange={(e) => upd({ name: e.target.value })} pattern="[a-z0-9][a-z0-9-]{0,62}" required />
        </label>
        <label>
          Hostnames (comma-separated)
          <input value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder="shop.example.org, www.shop.example.org" required />
        </label>
        <label>
          Origin URL
          <input value={s.origin.url} onChange={(e) => upd({ origin: { ...s.origin, url: e.target.value } })} placeholder="http://origin.internal:8080" required />
        </label>
        <label>
          Origin TLS server name (SNI, optional)
          <input value={s.origin.tls_server_name ?? ''} onChange={(e) => upd({ origin: { ...s.origin, tls_server_name: e.target.value || undefined } })} />
        </label>
        <label>
          Protection mode
          <select value={s.mode} onChange={(e) => upd({ mode: e.target.value as SiteConfig['mode'] })}>
            <option value="detect">Detection only (log, do not block)</option>
            <option value="block">Blocking</option>
            <option value="maintenance">Maintenance (503, nothing proxied)</option>
          </select>
        </label>
        <label>
          Paranoia level
          <select value={s.paranoia_level} onChange={(e) => upd({ paranoia_level: Number(e.target.value) })}>
            {[1, 2, 3, 4].map((p) => (
              <option key={p} value={p}>
                PL{p}
              </option>
            ))}
          </select>
        </label>
        <label>
          Certificate
          <select value={s.tls} onChange={(e) => upd({ tls: e.target.value as SiteConfig['tls'] })}>
            <option value="acme">ACME (automatic)</option>
            <option value="internal">Internal CA</option>
          </select>
        </label>
        <label title="Injections split across adjacent JSON fields (rules 100110/100111)">
          Split JSON injections
          <select
            value={s.json_cross_field ?? 'log'}
            onChange={(e) => upd({ json_cross_field: e.target.value as SiteConfig['json_cross_field'] })}
          >
            <option value="log">Log only</option>
            <option value="block">Block</option>
            <option value="off">Off</option>
          </select>
        </label>
        <label title="CRS response rules 950-956: SQL, Java, PHP and IIS errors, web shells, data leakage. Bodies are buffered up to the limit; the origin is asked for uncompressed responses.">
          Inspect responses
          <select
            value={s.response_inspection?.enabled ? 'on' : 'off'}
            onChange={(e) =>
              upd({ response_inspection: { ...(s.response_inspection ?? {}), enabled: e.target.value === 'on' } })
            }
          >
            <option value="off">Off</option>
            <option value="on">On (text/HTML, JSON, XML)</option>
          </select>
        </label>
        {s.response_inspection?.enabled && (
          <label>
            Response inspection limit (bytes)
            <input
              type="number"
              min={1024}
              max={4194304}
              value={s.response_inspection.max_bytes ?? 524288}
              onChange={(e) => upd({ response_inspection: { ...s.response_inspection!, max_bytes: Number(e.target.value) } })}
            />
          </label>
        )}
        <label>
          Max body (bytes)
          <input type="number" min={1024} value={s.max_body_bytes} onChange={(e) => upd({ max_body_bytes: Number(e.target.value) })} />
        </label>
        <label>
          Max arguments
          <input type="number" min={1} value={s.max_args} onChange={(e) => upd({ max_args: Number(e.target.value) })} />
        </label>
        <label>
          Concurrent inspections
          <input type="number" min={1} value={s.inspect_max} onChange={(e) => upd({ inspect_max: Number(e.target.value) })} />
        </label>
        <label>
          Health probe path
          <input value={s.probe_path} onChange={(e) => upd({ probe_path: e.target.value })} />
        </label>
      </div>
      {s.mode === 'maintenance' && <div className="warning">Maintenance mode answers 503 for every request of this site. Nothing reaches the origin.</div>}
      <fieldset>
        <legend>Allowed HTTP methods (empty = CRS default: GET, HEAD, POST, OPTIONS)</legend>
        {METHODS.map((m) => (
          <label key={m} className="check">
            <input
              type="checkbox"
              checked={(s.allowed_methods ?? []).includes(m)}
              onChange={(e) => upd({ allowed_methods: e.target.checked ? [...(s.allowed_methods ?? []), m] : (s.allowed_methods ?? []).filter((x) => x !== m) })}
            />
            {m}
          </label>
        ))}
      </fieldset>
      <fieldset>
        <legend>Scoped exclusions (false positives only: a rule + target and/or path, with a justification)</legend>
        {exclusions.map((x, i) => (
          <div key={i} className="excl-row">
            <input type="number" placeholder="Rule ID" value={x.rule_id || ''} onChange={(e) => setExcl(i, { rule_id: Number(e.target.value) })} />
            <input placeholder="Target, e.g. ARGS:q" value={x.target ?? ''} onChange={(e) => setExcl(i, { target: e.target.value })} />
            <input placeholder="Path prefix, e.g. /search" value={x.path_prefix ?? ''} onChange={(e) => setExcl(i, { path_prefix: e.target.value })} />
            <input placeholder="Justification" value={x.note} onChange={(e) => setExcl(i, { note: e.target.value })} />
            <button type="button" className="ghost" onClick={() => upd({ exclusions: exclusions.filter((_, j) => j !== i) })}>
              Remove
            </button>
          </div>
        ))}
        <button type="button" className="ghost" onClick={() => upd({ exclusions: [...exclusions, { rule_id: 0, note: '' }] })}>
          Add exclusion
        </button>
      </fieldset>
      <OpenAPIImport
        onAdd={(prefix, spec) => {
          try {
            const policy = behaviour.trim() ? JSON.parse(behaviour) : {};
            const sec = policy.api_security ?? { mode: 'log', schemas: [] };
            sec.schemas = [...(sec.schemas ?? []).filter((x: { path_prefix: string }) => x.path_prefix !== prefix), { path_prefix: prefix, spec }];
            policy.api_security = sec;
            setBehaviour(JSON.stringify(policy, null, 2));
            setError('');
          } catch (err) {
            setError(`Behaviour policy: ${err instanceof Error ? err.message : String(err)}`);
          }
        }}
      />
      <fieldset className="stack">
        <legend>Security headers on responses (empty = the origin's headers unchanged) — JSON, validated on save</legend>
        <textarea className="mono" rows={6} value={headers} onChange={(e) => setHeaders(e.target.value)} spellCheck={false}
          placeholder='{"set": {"X-Content-Type-Options": "nosniff"}, "remove": ["Server"]}' />
        <p className="muted">
          set: Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Content-Security-Policy (and -Report-Only),
          Permissions-Policy, Cross-Origin-Resource/Opener/Embedder-Policy. A header the origin already sends is kept unless override is true.
          remove: only Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version, X-Generator.
        </p>
        <div>
          <button type="button" className="ghost" onClick={() => setHeaders(JSON.stringify(RECOMMENDED_HEADERS, null, 2))}>
            Use recommended headers
          </button>
        </div>
      </fieldset>
      <fieldset className="stack">
        <legend>Behaviour policy (rate_limits, login_protection, bot incl. challenge, traffic_baseline, api_security with OpenAPI documents, websocket for message inspection) — JSON, validated on save</legend>
        <textarea className="mono" rows={10} value={behaviour} onChange={(e) => setBehaviour(e.target.value)} spellCheck={false}
          placeholder='{"rate_limits": [{"name": "api", "path_prefix": "/api", "requests": 100, "window_seconds": 60, "block_seconds": 60}]}' />
        <span className="muted small">
          Example login protection: {'{"login_protection": [{"name": "login", "path": "/login", "max_failures": 5, "window_seconds": 300, "block_seconds": 900}]}'}.
          A failed login can also be a redirect (failure_redirect) or a text in the response (failure_body); username_field with account_max_failures locks an account
          attacked from many addresses; stuffing_action "challenge" (with bot mode challenge) requires a browser check for logins during credential stuffing.
          Without a bot section, bot scoring only logs; detection-mode sites never refuse.
        </span>
      </fieldset>
      {error && <div className="error">{error}</div>}
      <div className="actions">
        <button disabled={busy}>Save</button>
        <button type="button" className="ghost" onClick={onCancel}>
          Cancel
        </button>
      </div>
      <p className="muted">Saved changes take effect only after publishing. The node validates, applies and probes every bundle, and rolls back on failure.</p>
    </form>
  );
}

// OpenAPI import (L-043): the server converts YAML to JSON (no anchors or aliases), compiles the
// document and lists what the proxy will not enforce; the document is added to api_security, in log
// mode when the site has no API policy yet, so it is observed before it blocks.
function OpenAPIImport({ onAdd }: { onAdd: (prefix: string, spec: unknown) => void }) {
  const [doc, setDoc] = useState('');
  const [prefix, setPrefix] = useState('/api');
  const [warnings, setWarnings] = useState<string[] | null>(null);
  const [error, setError] = useState('');
  const check = async () => {
    setError('');
    setWarnings(null);
    try {
      const r = await api<{ spec: unknown; warnings: string[] }>('POST', '/api/openapi/check', { document: doc });
      setWarnings(r.warnings);
      onAdd(prefix, r.spec);
      setDoc('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };
  return (
    <fieldset className="stack">
      <legend>Import an OpenAPI 3.0/3.1 document (YAML or JSON) into api_security</legend>
      <label>
        Path prefix
        <input value={prefix} onChange={(e) => setPrefix(e.target.value)} />
      </label>
      <textarea className="mono" rows={5} value={doc} onChange={(e) => setDoc(e.target.value)} spellCheck={false} placeholder="openapi: 3.0.3" />
      <div>
        <button type="button" className="ghost" disabled={!doc.trim()} onClick={check}>
          Check and add
        </button>
      </div>
      {error && <div className="error">{error}</div>}
      {warnings && (
        <div className={warnings.length ? 'notice' : 'muted'}>
          {warnings.length ? (
            <>
              Added. Not enforced by the proxy:
              <ul>
                {warnings.map((w) => (
                  <li key={w} className="mono">
                    {w}
                  </li>
                ))}
              </ul>
            </>
          ) : (
            'Added: every part of the document is enforced.'
          )}
        </div>
      )}
    </fieldset>
  );
}

export default function SitesPage({ me }: { me: Me }) {
  const [sites, setSites] = useState<SiteRow[] | null>(null);
  const [bundle, setBundle] = useState<BundleState | null>(null);
  const [editing, setEditing] = useState<{ cfg: SiteConfig; isNew: boolean } | null>(null);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');
  const write = can(me, 'sites:write');

  const load = async () => {
    try {
      const [s, b] = await Promise.all([api<{ sites: SiteRow[] }>('GET', '/api/sites'), api<BundleState>('GET', '/api/bundle/status')]);
      setSites(s.sites.filter((x) => x.status !== 'deleted'));
      setBundle(b);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  useEffect(() => {
    load();
  }, []);

  const del = async (name: string) => {
    if (!window.confirm(`Delete site ${name}? It stops being protected after the next publication.`)) return;
    try {
      await api('DELETE', `/api/sites/${encodeURIComponent(name)}`);
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const publish = async () => {
    if (!window.confirm('Publish the saved configuration of all sites to the WAF node?')) return;
    try {
      const r = await api<{ version: string; sites: number }>('POST', '/api/publish');
      setMsg(`Bundle ${r.version} published with ${r.sites} site(s). The node applies it within seconds.`);
      window.setTimeout(load, 8000);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <section>
      <header className="page-head">
        <h1>Protected sites</h1>
        {write && (
          <div className="actions">
            <button onClick={() => setEditing({ cfg: blank, isNew: true })}>New site</button>
            {can(me, 'bundle:publish') && (
              <button className="primary" onClick={publish}>
                Publish to WAF
              </button>
            )}
          </div>
        )}
      </header>
      {msg && <div className="notice">{msg}</div>}
      {error && <div className="error">{error}</div>}
      {editing && (
        <Editor
          initial={editing.cfg}
          isNew={editing.isNew}
          onCancel={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            load();
          }}
        />
      )}
      {bundle && (
        <div className="card">
          <h3>Node configuration</h3>
          <p>
            Active bundle: <span className="mono">{bundle.available ? bundle.current || 'fail-closed bootstrap' : 'unknown'}</span>
          </p>
          {bundle.history?.[0] && (
            <p className="muted">
              Last event: {bundle.history[0].action} {bundle.history[0].version} at {fmtTime(bundle.history[0].time)}
              {bundle.history[0].reason ? ` — ${bundle.history[0].reason}` : ''}
            </p>
          )}
        </div>
      )}
      {sites === null ? (
        <p className="muted">Loading…</p>
      ) : (
        <div className="card table-wrap">
          <table>
            <thead>
              <tr>
                <th>Site</th>
                <th>Hostnames</th>
                <th>Origin</th>
                <th>Mode</th>
                <th>PL</th>
                <th>Updated</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sites.map((x) => (
                <tr key={x.name}>
                  <td>{x.name}</td>
                  <td>{x.config.hosts?.join(', ')}</td>
                  <td className="mono">{x.config.origin?.url}</td>
                  <td>
                    <span className={`badge ${x.config.mode}`}>{x.config.mode}</span>
                  </td>
                  <td>{x.config.paranoia_level}</td>
                  <td className="nowrap">
                    {fmtTime(x.updated_at)} {!x.published && <span className="badge detected" title="Saved but not yet published">unpublished</span>}
                  </td>
                  <td className="nowrap">
                    {write && (
                      <>
                        <button className="ghost" onClick={() => setEditing({ cfg: x.config, isNew: false })}>
                          Edit
                        </button>
                        <button className="ghost danger" onClick={() => del(x.name)}>
                          Delete
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
              {sites.length === 0 && (
                <tr>
                  <td colSpan={7} className="muted">
                    No sites yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
