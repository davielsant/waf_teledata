import { useCallback, useEffect, useState } from 'react';
import { api, ApiError, can, Me, setCsrf } from './api';
import Login from './pages/Login';
import OverviewPage from './pages/Overview';
import EventsPage from './pages/Events';
import SitesPage from './pages/Sites';
import UsersPage from './pages/Users';
import AuditPage from './pages/Audit';
import IntelPage from './pages/Intel';
import LearningPage from './pages/Learning';
import ResponsePage from './pages/Response';
import UsagePage from './pages/Usage';
import PlatformPage from './pages/Platform';
import AccountPage from './pages/Account';

type Page = 'overview' | 'events' | 'sites' | 'intel' | 'learning' | 'response' | 'usage' | 'users' | 'audit' | 'platform' | 'account';

const NAV: { page: Page; label: string; perm: string }[] = [
  { page: 'overview', label: 'Overview', perm: 'overview:read' },
  { page: 'events', label: 'Security events', perm: 'events:read' },
  { page: 'sites', label: 'Protected sites', perm: 'sites:read' },
  { page: 'intel', label: 'Threat intelligence', perm: 'intel:read' },
  { page: 'learning', label: 'Learning', perm: 'learning:read' },
  { page: 'response', label: 'Automatic response', perm: 'response:read' },
  { page: 'usage', label: 'Usage', perm: 'usage:read' },
  { page: 'users', label: 'Users', perm: 'users:manage' },
  { page: 'audit', label: 'Audit log', perm: 'audit:read' },
  { page: 'platform', label: 'Platform', perm: 'platform:orgs' },
  { page: 'account', label: 'My account', perm: '' },
];

function currentPage(): Page {
  const p = window.location.hash.replace(/^#\//, '') as Page;
  return NAV.some((n) => n.page === p) ? p : 'overview';
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState<Page>(currentPage());

  const refresh = useCallback(async () => {
    try {
      const m = await api<Me>('GET', '/api/auth/me');
      setCsrf(m.csrf_token);
      setMe(m);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) console.error(e);
      setMe(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const onHash = () => setPage(currentPage());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, [refresh]);

  const logout = async () => {
    try {
      await api('POST', '/api/auth/logout');
    } finally {
      setMe(null);
      setCsrf('');
    }
  };

  if (loading) return <div className="splash">Loading…</div>;
  if (!me || !me.mfa_passed || me.must_change_password) return <Login me={me} onDone={refresh} />;

  const visible = NAV.filter((n) => n.perm === '' || can(me, n.perm));
  const active = visible.some((n) => n.page === page) ? page : visible[0]?.page;

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">◆</span> WAF Teledata
        </div>
        <nav>
          {visible.map((n) => (
            <a key={n.page} href={`#/${n.page}`} className={n.page === active ? 'active' : ''}>
              {n.label}
            </a>
          ))}
        </nav>
        <div className="whoami">
          <div className="email">{me.email}</div>
          <div className="roles">{me.roles.join(', ')}</div>
          <button className="link" onClick={logout}>
            Sign out
          </button>
        </div>
      </aside>
      <main className="content">
        {active === 'overview' && <OverviewPage />}
        {active === 'events' && <EventsPage me={me} />}
        {active === 'sites' && <SitesPage me={me} />}
        {active === 'users' && <UsersPage me={me} />}
        {active === 'intel' && <IntelPage me={me} />}
        {active === 'learning' && <LearningPage me={me} />}
        {active === 'response' && <ResponsePage me={me} />}
        {active === 'usage' && <UsagePage />}
        {active === 'audit' && <AuditPage />}
        {active === 'platform' && <PlatformPage />}
        {active === 'account' && <AccountPage me={me} />}
      </main>
    </div>
  );
}
