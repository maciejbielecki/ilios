import { lazy, Suspense, useState, type ReactNode } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { useAuth } from './auth/AuthContext';
import { RequirePerm } from './auth/Can';
import type { Permission } from './api/types';
import { AppShell } from './layout/AppShell';
import { ReauthDialog } from './components/ReauthDialog';
import { FullScreenLoader } from './pages/auth/AuthLayout';
import LoginPage from './pages/auth/LoginPage';
import { OutagePage } from './pages/auth/OutagePage';
import SetupPage from './pages/auth/SetupPage';
import ChangePasswordPage from './pages/auth/ChangePasswordPage';
import { t } from './i18n';

const MfaEnrollment = lazy(() => import('./pages/auth/MfaEnrollmentPage'));
const Trust = lazy(() => import('./pages/auth/TrustPage'));
const Overview = lazy(() => import('./pages/overview/OverviewPage'));
const HowItWorks = lazy(() => import('./pages/help/HowItWorksPage'));
const Systems = lazy(() => import('./pages/systems/SystemsPage'));
const SystemDetail = lazy(() => import('./pages/systems/SystemDetailPage'));
const Agents = lazy(() => import('./pages/agents/AgentsPage'));
const AgentDetail = lazy(() => import('./pages/agents/AgentDetailPage'));
const Enrollment = lazy(() => import('./pages/agents/EnrollmentPage'));
const Incidents = lazy(() => import('./pages/incidents/IncidentsPage'));
const IncidentDetail = lazy(() => import('./pages/incidents/IncidentDetailPage'));
const EventExplorer = lazy(() => import('./pages/events/EventExplorerPage'));
const AiCenter = lazy(() => import('./pages/ai/AiCenterPage'));
const Providers = lazy(() => import('./pages/ai/ProvidersPage'));
const Approvals = lazy(() => import('./pages/approvals/ApprovalsPage'));
const Integrations = lazy(() => import('./pages/integrations/IntegrationsPage'));
const Modules = lazy(() => import('./pages/modules/ModulesPage'));
const Rules = lazy(() => import('./pages/rules/RulesPage'));
const SigmaImport = lazy(() => import('./pages/rules/SigmaImportPage'));
const RuleEditor = lazy(() => import('./pages/rules/RuleEditorPage'));
const Audit = lazy(() => import('./pages/audit/AuditPage'));
const Settings = lazy(() => import('./pages/settings/SettingsPage'));
const Profile = lazy(() => import('./pages/profile/ProfilePage'));
const Reports = lazy(() => import('./pages/reports/ReportsPage'));
const ReportView = lazy(() => import('./pages/reports/ReportViewPage'));
// development only: the UI kit (`/dev/kit`). `import.meta.env.DEV` is a build-time constant: the chunk is not emitted in production.
const DevKit = import.meta.env.DEV ? lazy(() => import('./pages/dev/KitPage')) : null;
const DevKitReading = import.meta.env.DEV ? lazy(() => import('./pages/dev/KitPage').then((m) => ({ default: m.KitReadingPage }))) : null;

function RequireAuth({ children }: { children: ReactNode }) {
  const { me, needsSetup, signedOut, outage } = useAuth();
  const loc = useLocation();
  // the page for the second step stays until the recovery codes are saved; the server is content a moment earlier
  const needed = !!me?.mfa_enrollment_required;
  const [enrolling, setEnrolling] = useState<'no' | 'running' | 'saved'>('no');
  if (needed && enrolling === 'no') setEnrolling('running');
  if (!needed && enrolling === 'saved') setEnrolling('no');
  if (needsSetup) return <Navigate to="/setup" replace />;
  if (outage) return <OutagePage />;
  if (me === undefined) return <FullScreenLoader />;
  if (me === null) {
    // after an explicit sign-out the next user must not be sent to this user's last page
    const next = signedOut ? '' : loc.pathname + loc.search;
    return <Navigate to={next && next !== '/' ? `/login?next=${encodeURIComponent(next)}` : '/login'} replace />;
  }
  if (me.user.must_change_password) return <ChangePasswordPage forced />;
  if (needed || enrolling === 'running') return <Suspense fallback={<FullScreenLoader />}><MfaEnrollment onDone={() => setEnrolling('saved')} /></Suspense>;
  return <>{children}</>;
}

function P({ perm, children }: { perm: Permission | Permission[]; children: ReactNode }) {
  return <RequirePerm perm={perm}>{children}</RequirePerm>;
}

/** Landing page: the overview when permitted, otherwise the first reachable page. */
function Home() {
  const { can } = useAuth();
  if (can('dashboard:read')) return <Overview />;
  if (can('incidents:read')) return <Navigate to="/incidents" replace />;
  if (can('events:read')) return <Navigate to="/logs" replace />;
  return <Navigate to="/profile" replace />;
}

function IntegrationsRedirect() {
  const loc = useLocation();
  return <Navigate to={{ pathname: '/notifications', search: loc.search }} replace />;
}

export function NotFound() {
  return (
    <div className="state-panel">
      <h1>{t('Page not found')}</h1>
      <p className="state-text">{t('There is nothing at this address.')}</p>
      <Link className="btn btn-primary" to="/">
        {t('Go to Overview')}
      </Link>
    </div>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/setup" element={<SetupPage />} />
      <Route path="/trust" element={<Suspense fallback={<FullScreenLoader />}><Trust /></Suspense>} />
      <Route
        element={
          <RequireAuth>
            <AppShell />
            <ReauthDialog />
          </RequireAuth>
        }
      >
        <Route index element={<Home />} />
        <Route path="systems" element={<P perm="systems:read"><Systems /></P>} />
        <Route path="systems/:id" element={<P perm="systems:read"><SystemDetail /></P>} />
        <Route path="agents" element={<P perm="agents:read"><Agents /></P>} />
        <Route path="agents/enroll" element={<P perm="agents:enroll"><Enrollment /></P>} />
        <Route path="agents/:id" element={<P perm="agents:read"><AgentDetail /></P>} />
        <Route path="incidents" element={<P perm="incidents:read"><Incidents /></P>} />
        <Route path="incidents/:id" element={<P perm="incidents:read"><IncidentDetail /></P>} />
        <Route path="network" element={<P perm="events:read"><EventExplorer view="network" /></P>} />
        <Route path="processes" element={<P perm="events:read"><EventExplorer view="processes" /></P>} />
        <Route path="files" element={<P perm="events:read"><EventExplorer view="files" /></P>} />
        <Route path="databases" element={<P perm="events:read"><EventExplorer view="databases" /></P>} />
        <Route path="applications" element={<P perm="events:read"><EventExplorer view="applications" /></P>} />
        <Route path="logs" element={<P perm="events:read"><EventExplorer view="logs" /></P>} />
        <Route path="ai" element={<P perm="ai:read"><AiCenter /></P>} />
        <Route path="ai/providers" element={<P perm="ai:read"><Providers /></P>} />
        <Route path="approvals" element={<P perm="remediation:read"><Approvals /></P>} />
        <Route path="notifications" element={<P perm="integrations:read"><Integrations /></P>} />
        <Route path="integrations" element={<IntegrationsRedirect />} />
        <Route path="modules" element={<P perm="modules:read"><Modules /></P>} />
        <Route path="rules" element={<P perm="rules:read"><Rules /></P>} />
        <Route path="rules/import-sigma" element={<P perm="rules:read"><SigmaImport /></P>} />
        <Route path="rules/new" element={<P perm="rules:write"><RuleEditor /></P>} />
        <Route path="rules/:id" element={<P perm="rules:read"><RuleEditor /></P>} />
        <Route path="audit" element={<P perm="audit:read"><Audit /></P>} />
        <Route path="settings" element={<P perm={['settings:read', 'users:manage', 'remediation:read', 'agents:read']}><Settings /></P>} />
        <Route path="profile" element={<Profile />} />
        <Route path="how-it-works" element={<HowItWorks />} />
        <Route path="reports" element={<P perm="reports:read"><Reports /></P>} />
        <Route path="reports/:id" element={<P perm="reports:read"><ReportView /></P>} />
        {DevKit ? <Route path="dev/kit" element={<DevKit />} /> : null}
        {DevKitReading ? <Route path="dev/kit/reading" element={<DevKitReading />} /> : null}
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
