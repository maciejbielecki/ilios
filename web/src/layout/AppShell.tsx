import { Suspense, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { ChevronDown, ChevronRight, ChevronsLeft, ChevronsRight, CircleHelp, LogOut, Menu, Monitor, Moon, Sun, UserRound } from 'lucide-react';
import { asItems } from '../api/client';
import { useApiQuery } from '../api/hooks';
import type { ListResponse, RemediationAction } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { Logo } from '../components/Logo';
import { PageBoundary } from '../components/PageBoundary';
import { SourceLink } from '../components/SourceLink';
import { Skeleton, cx } from '../components/ui';
import { roleName } from '../lib/roles';
import { isOpenManualTask } from '../lib/remediation';
import { confirmSignOut } from '../lib/unsavedWork';
import { useRealtime } from '../realtime/RealtimeProvider';
import type { WsStatus } from '../realtime/ws';
import { useThemePref, type ThemePref } from '../lib/theme';
import { useMediaQuery } from '../lib/useMediaQuery';
import { HELP_LABEL, HELP_ROUTE, NAV, type NavGroup, type NavItem } from './nav';
import '../pages/help/shell.css';
import { t, tid } from '../i18n';

const COLLAPSE_KEY = 'ilios.nav.collapsed';
const ADMIN_KEY = 'ilios.nav.administration';
/** Below this the sidebar is a drawer (styles/app.css). */
const DRAWER = '(max-width: 860px)';

function ConnectionIndicator({ status }: { status: WsStatus }) {
  const meta: Record<WsStatus, { label: string; cls: string; title: string }> = {
    open: { label: t('Live'), cls: 'dot-good', title: t('Real-time connection established') },
    connecting: { label: t('Connecting'), cls: 'dot-info', title: t('Opening real-time connection') },
    reconnecting: { label: t('Reconnecting'), cls: 'dot-warn', title: t('Real-time connection lost; retrying with backoff') },
    closed: { label: t('Offline'), cls: 'dot-off', title: t('Real-time connection closed') },
    idle: { label: t('Offline'), cls: 'dot-off', title: t('Real-time connection not started') },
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
  const themes = { pref: tid(`theme.${pref}`, pref), next: tid(`theme.${next}`, next) };
  const Icon = pref === 'dark' ? Moon : pref === 'light' ? Sun : Monitor;
  return (
    <button
      type="button"
      className="icon-btn"
      onClick={() => setPref(next)}
      aria-label={t('Theme: {pref}. Switch to {next}', themes)}
      title={t('Theme: {pref} (click for {next})', themes)}
    >
      <Icon size={16} />
    </button>
  );
}

/** Open approvals, or null until both queries have settled (or when not permitted). */
function useApprovalsCount(): number | null {
  const { can } = useAuth();
  const enabled = can('remediation:read');
  const proposed = useApiQuery<ListResponse<RemediationAction>>(enabled ? '/remediations' : null, { status: 'proposed', limit: 200 });
  const approved = useApiQuery<ListResponse<RemediationAction>>(enabled ? '/remediations' : null, { status: 'approved', limit: 200 });
  if (!enabled) return null;
  // both queries must have answered: otherwise the badge shows the first one's count, then the sum.
  // `data` is kept during background refetches (placeholderData), so a refresh does not flicker.
  if (proposed.isPending || approved.isPending) return null;
  return asItems(proposed.data).length + asItems(approved.data).filter(isOpenManualTask).length;
}

function isItemActive(item: NavItem, pathname: string): boolean {
  if (item.match) return item.match.some((m) => pathname === m || pathname.startsWith(`${m}/`));
  if (item.to === '/') return pathname === '/';
  return pathname === item.to || pathname.startsWith(`${item.to}/`);
}

function NavEntries({ group, items, collapsed, approvals }: { group: NavGroup; items: NavItem[]; collapsed: boolean; approvals: number | null }) {
  const { pathname } = useLocation();
  const [opened, setOpened] = useState(() => localStorage.getItem(ADMIN_KEY) === '1');
  const here = items.some((i) => isItemActive(i, pathname));
  // the narrow rail has no room for a heading: its icons are always there
  const open = !group.folded || opened || here || collapsed;
  return (
    <div className="nav-group">
      {group.folded && !collapsed ? (
        <button
          type="button"
          className="nav-group-toggle"
          aria-expanded={open}
          disabled={here}
          title={here ? t('You are on one of these pages.') : undefined}
          onClick={() => {
            setOpened(!opened);
            localStorage.setItem(ADMIN_KEY, opened ? '0' : '1');
          }}
        >
          {group.label}
          {open ? <ChevronDown size={13} aria-hidden /> : <ChevronRight size={13} aria-hidden />}
        </button>
      ) : null}
      {open ? (
        <ul>
          {items.map((i) => {
            const active = isItemActive(i, pathname);
            return (
              <li key={i.to}>
                {/* not NavLink: it drops aria-current when only a `match` path is active */}
                <Link to={i.to} className={cx('nav-link', active && 'active')} title={collapsed ? i.label : undefined} aria-current={active ? 'page' : undefined}>
                  <i.icon size={16} aria-hidden />
                  <span className="nav-label">{i.label}</span>
                  {i.badge === 'approvals' && approvals !== null && approvals > 0 ? (
                    <span className="nav-badge" role="status" aria-label={t('Waiting for approval: {approvals}', { approvals })} title={t('Waiting for approval: {approvals}', { approvals })}>
                      {approvals}
                    </span>
                  ) : null}
                </Link>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}

export function AppShell() {
  const { user, canAny, logout } = useAuth();
  const { status } = useRealtime();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(COLLAPSE_KEY) === '1');
  const [mobileOpen, setMobileOpen] = useState(false);
  const loc = useLocation();
  const navigate = useNavigate();
  const approvals = useApprovalsCount();

  const drawer = useMediaQuery(DRAWER);
  const navRef = useRef<HTMLElement>(null);
  const menuRef = useRef<HTMLButtonElement>(null);

  useEffect(() => setMobileOpen(false), [loc.pathname]);
  useEffect(() => {
    if (!drawer || !mobileOpen) return;
    navRef.current?.querySelector('a')?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      setMobileOpen(false);
      menuRef.current?.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [drawer, mobileOpen]);
  useEffect(() => {
    localStorage.setItem(COLLAPSE_KEY, collapsed ? '1' : '0');
  }, [collapsed]);

  return (
    <div className={cx('shell', collapsed && 'nav-collapsed', mobileOpen && 'nav-open')}>
      <a className="skip-link" href="#main">
        {t('Skip to content')}
      </a>
      {/* the closed drawer is only moved out of sight: `inert` takes its links out of the tab order as well */}
      <aside className="sidebar" aria-label={t('Main navigation')} inert={drawer && !mobileOpen}>
        <div className="sidebar-brand">
          <Logo size={28} wordmark={!collapsed} />
        </div>
        <nav className="sidebar-nav" ref={navRef}>
          {NAV.map((g) => {
            const items = g.items.filter((i) => canAny(i.perms));
            if (items.length === 0) return null;
            return <NavEntries key={g.label ?? 'main'} group={g} items={items} collapsed={collapsed && !drawer} approvals={approvals} />;
          })}
        </nav>
        <NavLink to={HELP_ROUTE} className="sidebar-source sidebar-help" title={HELP_LABEL}>
          <CircleHelp size={16} aria-hidden />
          <span className="nav-label">{HELP_LABEL}</span>
        </NavLink>
        <SourceLink variant="sidebar" />
        <button type="button" className="sidebar-collapse" onClick={() => setCollapsed((c) => !c)} aria-label={collapsed ? t('Expand navigation') : t('Collapse navigation')}>
          {collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}
          <span className="nav-label">{t('Collapse')}</span>
        </button>
      </aside>
      <div className="scrim" onClick={() => setMobileOpen(false)} aria-hidden />
      <div className="main-col">
        <header className="topbar">
          <button type="button" ref={menuRef} className="icon-btn mobile-only" aria-label={t('Open navigation')} aria-expanded={mobileOpen} onClick={() => setMobileOpen(true)}>
            <Menu size={18} />
          </button>
          <span className="mobile-only">
            <Logo size={24} />
          </span>
          <div className="topbar-spacer" />
          <ConnectionIndicator status={status} />
          <NavLink to={HELP_ROUTE} className="icon-btn help-btn" aria-label={HELP_LABEL} title={HELP_LABEL}>
            <CircleHelp size={16} aria-hidden />
          </NavLink>
          <ThemeToggle />
          <NavLink to="/profile" className="topbar-user" title={t('Profile & security')}>
            <UserRound size={16} aria-hidden />
            <span className="hide-sm">{user?.display_name || user?.username}</span>
            <span className="role-chip">{roleName(user?.role)}</span>
          </NavLink>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('Sign out')}
            title={t('Sign out')}
            onClick={async () => {
              if (!confirmSignOut()) return;
              await logout();
              navigate('/login', { replace: true });
            }}
          >
            <LogOut size={16} />
          </button>
        </header>
        <main id="main" className="content" tabIndex={-1}>
          <PageBoundary key={loc.pathname}>
            <Suspense fallback={<Skeleton rows={8} />}>
              <Outlet />
            </Suspense>
          </PageBoundary>
        </main>
      </div>
    </div>
  );
}
