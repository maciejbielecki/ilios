import { Suspense, useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { ChevronsLeft, ChevronsRight, LogOut, Menu, Monitor, Moon, Sun, UserRound } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { Logo } from '../components/Logo';
import { SourceLink } from '../components/SourceLink';
import { Skeleton, cx } from '../components/ui';
import { useRealtime } from '../realtime/RealtimeProvider';
import type { WsStatus } from '../realtime/ws';
import { useThemePref, type ThemePref } from '../lib/theme';
import { NAV } from './nav';

const COLLAPSE_KEY = 'ilios.nav.collapsed';

function ConnectionIndicator({ status }: { status: WsStatus }) {
  const meta: Record<WsStatus, { label: string; cls: string; title: string }> = {
    open: { label: 'Live', cls: 'dot-good', title: 'Real-time connection established' },
    connecting: { label: 'Connecting', cls: 'dot-info', title: 'Opening real-time connection' },
    reconnecting: { label: 'Reconnecting', cls: 'dot-warn', title: 'Real-time connection lost; retrying with backoff' },
    closed: { label: 'Offline', cls: 'dot-off', title: 'Real-time connection closed' },
    idle: { label: 'Offline', cls: 'dot-off', title: 'Real-time connection not started' },
  };
  const m = meta[status];
  return (
    <span className={cx('state-dot', 'conn', m.cls)} title={m.title} role="status" aria-live="polite">
      {m.label}
    </span>
  );
}

function ThemeToggle() {
  const [pref, setPref] = useThemePref();
  const order: ThemePref[] = ['system', 'light', 'dark'];
  const next = order[(order.indexOf(pref) + 1) % order.length] as ThemePref;
  const Icon = pref === 'dark' ? Moon : pref === 'light' ? Sun : Monitor;
  return (
    <button
      type="button"
      className="icon-btn"
      onClick={() => setPref(next)}
      aria-label={`Theme: ${pref}. Switch to ${next}`}
      title={`Theme: ${pref} (click for ${next})`}
    >
      <Icon size={16} />
    </button>
  );
}

export function AppShell() {
  const { user, canAny, logout } = useAuth();
  const { status } = useRealtime();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(COLLAPSE_KEY) === '1');
  const [mobileOpen, setMobileOpen] = useState(false);
  const loc = useLocation();
  const navigate = useNavigate();

  useEffect(() => setMobileOpen(false), [loc.pathname]);
  useEffect(() => {
    localStorage.setItem(COLLAPSE_KEY, collapsed ? '1' : '0');
  }, [collapsed]);

  return (
    <div className={cx('shell', collapsed && 'nav-collapsed', mobileOpen && 'nav-open')}>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className="sidebar" aria-label="Main navigation">
        <div className="sidebar-brand">
          <Logo size={28} wordmark={!collapsed} />
        </div>
        <nav className="sidebar-nav">
          {NAV.map((g) => {
            const items = g.items.filter((i) => canAny(i.perms));
            if (items.length === 0) return null;
            return (
              <div className="nav-group" key={g.label}>
                <div className="nav-group-label">{g.label}</div>
                <ul>
                  {items.map((i) => (
                    <li key={i.to}>
                      <NavLink to={i.to} end={i.to === '/' || i.to === '/ai'} className={({ isActive }) => cx('nav-link', isActive && 'active')} title={collapsed ? i.label : undefined}>
                        <i.icon size={16} aria-hidden />
                        <span className="nav-label">{i.label}</span>
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </nav>
        <SourceLink variant="sidebar" />
        <button type="button" className="sidebar-collapse" onClick={() => setCollapsed((c) => !c)} aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}>
          {collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}
          <span className="nav-label">Collapse</span>
        </button>
      </aside>
      <div className="scrim" onClick={() => setMobileOpen(false)} aria-hidden />
      <div className="main-col">
        <header className="topbar">
          <button type="button" className="icon-btn mobile-only" aria-label="Open navigation" onClick={() => setMobileOpen(true)}>
            <Menu size={18} />
          </button>
          <span className="mobile-only">
            <Logo size={24} />
          </span>
          <div className="topbar-spacer" />
          <ConnectionIndicator status={status} />
          <ThemeToggle />
          <NavLink to="/profile" className="topbar-user" title="Profile & security">
            <UserRound size={16} aria-hidden />
            <span className="hide-sm">{user?.display_name || user?.username}</span>
            <span className="role-chip">{user?.role}</span>
          </NavLink>
          <button
            type="button"
            className="icon-btn"
            aria-label="Sign out"
            title="Sign out"
            onClick={async () => {
              await logout();
              navigate('/login', { replace: true });
            }}
          >
            <LogOut size={16} />
          </button>
        </header>
        <main id="main" className="content" tabIndex={-1}>
          <Suspense fallback={<Skeleton rows={8} />}>
            <Outlet />
          </Suspense>
        </main>
      </div>
    </div>
  );
}
