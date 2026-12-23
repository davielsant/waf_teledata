import { FormEvent, useCallback, useEffect, useState } from 'react';
import { api, fmtTime } from '../api';

interface Org {
  id: string;
  name: string;
  slug: string;
  status: string;
  provider: boolean;
  created_at: string;
  users: number;
  sites: number;
  last_publication: string | null;
  max_inspections: number | null;
  node_pool: string | null;
}

interface OrgUsage {
  org_id: string;
  requests: number;
  blocked: number;
  detected: number;
  refused: number;
  events_dropped: number;
  spool_pct: number;
}

interface Node {
  id: string;
  name: string;
  created_at: string;
  disabled_at: string | null;
  last_seen_at: string | null;
  reported: { current?: string; intel_current?: string; agent?: string } | null;
  pool: string;
}

// The provider's view across organizations: metadata, counts and nodes only, never tenant content
// (ADR-0015). Secrets (temporary passwords, node tokens) are shown once and never stored here.
export default function PlatformPage() {
  const [orgs, setOrgs] = useState<Org[] | null>(null);
  const [usage, setUsage] = useState<Record<string, OrgUsage>>({});
  const [nodes, setNodes] = useState<Node[]>([]);
  const [latest, setLatest] = useState<{ bundles: Record<string, string>; intel: string }>({ bundles: {}, intel: '' });
  const [error, setError] = useState('');
  const [secret, setSecret] = useState('');
  const [newOrg, setNewOrg] = useState({ name: '', slug: '' });
  const [newNode, setNewNode] = useState({ name: '', pool: '' });

  const load = useCallback(async () => {
    try {
      const [o, u, n] = await Promise.all([
        api<{ organizations: Org[] }>('GET', '/api/platform/orgs'),
        api<{ usage: OrgUsage[] }>('GET', '/api/platform/usage?days=30'),
        api<{ nodes: Node[]; latest_bundles: Record<string, string>; latest_intel: string }>('GET', '/api/platform/nodes'),
      ]);
      setOrgs(o.organizations);
      setUsage(Object.fromEntries((u.usage ?? []).map((x) => [x.org_id, x])));
      setNodes(n.nodes ?? []);
      setLatest({ bundles: n.latest_bundles ?? {}, intel: n.latest_intel });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const run = async (fn: () => Promise<void>) => {
    setError('');
    setSecret('');
    try {
      await fn();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const createOrg = (ev: FormEvent) => {
    ev.preventDefault();
    run(async () => {
      await api('POST', '/api/platform/orgs', newOrg);
      setNewOrg({ name: '', slug: '' });
    });
  };
  const setStatus = (o: Org, status: string) => {
    const reason = window.prompt(`Reason to ${status === 'suspended' ? 'suspend' : 'reactivate'} ${o.name}:`);
    if (!reason) return;
    run(async () => {
      await api('PUT', `/api/platform/orgs/${o.id}`, { status, reason });
    });
  };
  const setLimit = (o: Org) => {
    const v = window.prompt(
      `Concurrent inspections for ${o.name} on each node, across all its sites (1-4096; empty for no organization bound):`,
      o.max_inspections ? String(o.max_inspections) : '',
    );
    if (v === null) return;
    const reason = window.prompt('Reason for the change:');
    if (!reason) return;
    run(async () => {
      await api('PUT', `/api/platform/orgs/${o.id}/limits`, { max_inspections: v.trim() === '' ? null : Number(v), reason });
      setSecret(`Inspection share of ${o.name} saved; it applies at the next publication.`);
    });
  };
  // Node pools (ADR-0021): an organization in a dedicated pool is served only by that pool's nodes.
  const setPool = (o: Org) => {
    const v = window.prompt(
      `Node pool for ${o.name} (a pool with at least one enabled node; empty for the shared pool):`,
      o.node_pool ?? '',
    );
    if (v === null) return;
    const reason = window.prompt('Reason for the change:');
    if (!reason) return;
    run(async () => {
      await api('PUT', `/api/platform/orgs/${o.id}/pool`, { pool: v.trim() === '' ? null : v.trim(), reason });
      setSecret(`Node pool of ${o.name} saved; its sites move at the next publication.`);
    });
  };
  const moveNode = (n: Node) => {
    const v = window.prompt(`Pool for node ${n.name}:`, n.pool);
    if (!v || v.trim() === n.pool) return;
    const reason = window.prompt('Reason for the change:');
    if (!reason) return;
    run(async () => {
      await api('PUT', `/api/platform/nodes/${n.id}/pool`, { pool: v.trim(), reason });
      setSecret(`Node ${n.name} moved to pool ${v.trim()}; it applies that pool's bundle at its next synchronisation.`);
    });
  };
  const addAdmin = (o: Org) => {
    const email = window.prompt(`Email of the first administrator of ${o.name}:`);
    if (!email) return;
    run(async () => {
      const r = await api<{ temporary_password: string }>('POST', `/api/platform/orgs/${o.id}/admins`, { email });
      setSecret(`Temporary password for ${email} (shown once; must be changed at first sign-in): ${r.temporary_password}`);
    });
  };
  const enrolNode = (ev: FormEvent) => {
    ev.preventDefault();
    run(async () => {
      const r = await api<{ name: string; token: string }>('POST', '/api/platform/nodes', {
        name: newNode.name,
        pool: newNode.pool.trim() || undefined,
      });
      setSecret(`Token for node ${r.name} (shown once; store it as the agent's NODE_TOKEN_FILE): ${r.token}`);
      setNewNode({ name: '', pool: '' });
    });
  };
  const disableNode = (n: Node) => {
    if (!window.confirm(`Disable node ${n.name}? It stops receiving configuration.`)) return;
    run(async () => {
      await api('POST', `/api/platform/nodes/${n.id}/disable`);
    });
  };

  return (
    <section>
      <header className="page-head">
        <h1>Platform</h1>
      </header>
      {error && <div className="error">{error}</div>}
      {secret && <div className="notice mono">{secret}</div>}

      <div className="card">
        <h3>Organizations</h3>
        <form className="filters" onSubmit={createOrg}>
          <input placeholder="Name" value={newOrg.name} onChange={(e) => setNewOrg({ ...newOrg, name: e.target.value })} required />
          <input placeholder="slug" value={newOrg.slug} onChange={(e) => setNewOrg({ ...newOrg, slug: e.target.value })} required />
          <button type="submit">Create organization</button>
        </form>
        {orgs === null ? (
          <p className="muted">Loading…</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Organization</th>
                  <th>Status</th>
                  <th>Users</th>
                  <th>Sites</th>
                  <th>Requests (30 d)</th>
                  <th>Blocked (30 d)</th>
                  <th title="Requests refused because inspection was saturated">Refused (30 d)</th>
                  <th title="Security events dropped by the proxies (buffer or spool full) and the fullest spool seen">Events dropped / spool</th>
                  <th title="Concurrent inspections per node across the organization's sites">Share</th>
                  <th title="Nodes that serve the organization's sites">Node pool</th>
                  <th>Last publication</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {orgs.map((o) => (
                  <tr key={o.id}>
                    <td>
                      {o.name} <span className="muted mono">{o.slug}</span> {o.provider && <span className="badge active">provider</span>}
                    </td>
                    <td>
                      <span className={`badge ${o.status === 'active' ? 'active' : 'disabled'}`}>{o.status}</span>
                    </td>
                    <td>{o.users}</td>
                    <td>{o.sites}</td>
                    <td>{(usage[o.id]?.requests ?? 0).toLocaleString()}</td>
                    <td>{(usage[o.id]?.blocked ?? 0).toLocaleString()}</td>
                    <td>{(usage[o.id]?.refused ?? 0).toLocaleString()}</td>
                    <td className={(usage[o.id]?.events_dropped ?? 0) > 0 ? 'danger-text' : ''}>
                      {(usage[o.id]?.events_dropped ?? 0).toLocaleString()} / {usage[o.id]?.spool_pct ?? 0} %
                    </td>
                    <td>
                      <button className="ghost" onClick={() => setLimit(o)}>
                        {o.max_inspections ?? 'none'}
                      </button>
                    </td>
                    <td>
                      <button className="ghost" onClick={() => setPool(o)}>
                        {o.node_pool ?? 'shared'}
                      </button>
                    </td>
                    <td className="nowrap">{fmtTime(o.last_publication)}</td>
                    <td className="nowrap">
                      <button className="ghost" onClick={() => addAdmin(o)}>
                        Add admin
                      </button>
                      {!o.provider &&
                        (o.status === 'active' ? (
                          <button className="ghost danger" onClick={() => setStatus(o, 'suspended')}>
                            Suspend
                          </button>
                        ) : (
                          <button className="ghost" onClick={() => setStatus(o, 'active')}>
                            Reactivate
                          </button>
                        ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h3>Nodes</h3>
        <p className="muted">
          Latest bundle <span className="mono">{latest.bundles.shared || '—'}</span> · latest intel <span className="mono">{latest.intel || '—'}</span>
        </p>
        <form className="filters" onSubmit={enrolNode}>
          <input placeholder="node name" value={newNode.name} onChange={(e) => setNewNode({ ...newNode, name: e.target.value })} required />
          <input placeholder="pool (shared)" value={newNode.pool} onChange={(e) => setNewNode({ ...newNode, pool: e.target.value })} />
          <button type="submit">Enrol node</button>
        </form>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Node</th>
                <th>Pool</th>
                <th>Applied bundle</th>
                <th>Applied intel</th>
                <th>Last seen</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {nodes.map((n) => {
                const inSync = !!n.reported?.current && n.reported.current === latest.bundles[n.pool];
                return (
                  <tr key={n.id}>
                    <td>
                      {n.name} {n.disabled_at && <span className="badge disabled">disabled</span>}
                    </td>
                    <td>
                      {n.disabled_at ? (
                        n.pool
                      ) : (
                        <button className="ghost" onClick={() => moveNode(n)}>
                          {n.pool}
                        </button>
                      )}
                    </td>
                    <td className="mono">
                      {n.reported?.current || '—'} {n.reported?.current && <span className={`badge ${inSync ? 'active' : 'detected'}`}>{inSync ? 'in sync' : 'behind'}</span>}
                    </td>
                    <td className="mono">{n.reported?.intel_current || '—'}</td>
                    <td className="nowrap">{fmtTime(n.last_seen_at)}</td>
                    <td>
                      {!n.disabled_at && (
                        <button className="ghost danger" onClick={() => disableNode(n)}>
                          Disable
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
