import { useState, useEffect, useCallback, useRef } from 'react';
import './index.css';

import { api, getSessionToken } from './api';
import { UserProfileResponse, Environment } from './types';

import LoginPage from './pages/LoginPage';
import PoliciesPage from './pages/PoliciesPage';
import TelemetryPage from './pages/TelemetryPage';
import WorkloadsPage from './pages/WorkloadsPage';
import AuditPage from './pages/AuditPage';
import TeamPage from './pages/TeamPage';
import SettingsPage from './pages/SettingsPage';

import Sidebar, { Page } from './components/Sidebar';
import Topbar from './components/Topbar';

// ─── Toast ───────────────────────────────────────────────────────────────────
interface Toast {
  id: number;
  message: string;
  type: 'success' | 'error' | 'info';
}

let toastIdSeq = 0;

function ToastContainer({ toasts, onDismiss }: { toasts: Toast[]; onDismiss: (id: number) => void }) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-5 right-5 z-[100] flex flex-col gap-2 w-80 pointer-events-none max-w-[calc(100vw-2.5rem)]">
      {toasts.map(t => (
        <div
          key={t.id}
          className={`pointer-events-auto flex items-start gap-2.5 p-3.5 rounded-lg border shadow-2xl text-xs md:text-sm animate-in slide-in-from-right-3 fade-in duration-200 ${
            t.type === 'error'   ? 'bg-[#1E1215]/95 border-red-500/40 text-red-200 backdrop-blur-sm' :
            t.type === 'success' ? 'bg-[#111E18]/95 border-emerald-500/40 text-emerald-200 backdrop-blur-sm' :
                                   'bg-[#111624]/95 border-blue-500/40 text-blue-200 backdrop-blur-sm'
          }`}
        >
          <span className="flex-1 break-words leading-snug">{t.message}</span>
          <button onClick={() => onDismiss(t.id)} className="opacity-60 hover:opacity-100 flex-shrink-0 mt-0.5 text-xs px-1">✕</button>
        </div>
      ))}
    </div>
  );
}

// ─── App ─────────────────────────────────────────────────────────────────────
export default function App() {
  const [profile, setProfile] = useState<UserProfileResponse | null>(null);
  const [envs, setEnvs] = useState<Environment[]>([]);
  const [currentEnv, setCurrentEnv] = useState<Environment | null>(null);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState<Page>('policies');
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [allRoles, setAllRoles] = useState<string[]>([]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const refreshRef = useRef(0);

  const addToast = useCallback((message: string, type: Toast['type'] = 'info') => {
    setToasts(ts => {
      // Deduplicate: if an identical message is already active, don't spam another copy
      if (ts.some(t => t.message === message)) {
        return ts;
      }
      const id = ++toastIdSeq;
      // Cap at maximum 3 visible toasts to prevent flooding the screen
      const trimmed = ts.length >= 3 ? ts.slice(ts.length - 2) : ts;
      setTimeout(() => {
        setToasts(current => current.filter(t => t.id !== id));
      }, 3500);
      return [...trimmed, { id, message, type }];
    });
  }, []);

  const dismissToast = (id: number) => setToasts(ts => ts.filter(t => t.id !== id));

  // ── Bootstrap ──────────────────────────────────────────────────────────────
  const bootstrap = useCallback(async () => {
    setLoading(true);
    try {
      const me = await api.getMe();
      setProfile(me);

      const orgId = me.organization?.id || me.organizations?.[0]?.id;
      if (!orgId) { setLoading(false); return; }

      const [envList, roles] = await Promise.all([
        api.listEnvironments(orgId),
        api.listRoles().catch(() => []),
      ]);

      const safeEnvs = Array.isArray(envList) ? envList : [];
      setEnvs(safeEnvs);
      if (safeEnvs.length > 0 && !currentEnv) setCurrentEnv(safeEnvs[0]);

      const safeRoles = Array.isArray(roles) ? roles.map((r: any) => r.id || r.name || r) : [];
      setAllRoles(safeRoles.length > 0 ? safeRoles : [
        'security_admin', 'policy_approver', 'auditor', 'org_admin', 'org_owner', 'platform_admin',
      ]);
    } catch {
      // Not logged in — will show login page
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (getSessionToken()) {
      bootstrap();
    } else {
      setLoading(false);
    }
  }, [bootstrap]);

  const handleLoginSuccess = () => bootstrap();

  const handleLogout = () => {
    api.logout();
    setProfile(null);
    setEnvs([]);
    setCurrentEnv(null);
    setPage('policies');
  };

  const handleRoleSwitch = async (newRole: string) => {
    try {
      const res = await api.switchRole(newRole);
      setProfile(prev => prev ? { ...prev, role: res.role } : prev);
      addToast(`Switched to ${newRole}.`, 'info');
    } catch (err: any) {
      addToast(err.message, 'error');
    }
  };

  const handleRefresh = async () => {
    const tick = ++refreshRef.current;
    setRefreshing(true);
    // Children reload on their own effect deps, but we can re-trigger by toggling a key.
    // Simple approach: just indicate refreshing briefly.
    setTimeout(() => { if (refreshRef.current === tick) setRefreshing(false); }, 800);
  };

  // ── Loading ────────────────────────────────────────────────────────────────
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#0F1117]">
        <div className="flex flex-col items-center gap-3 text-slate-500">
          <div className="w-8 h-8 border-2 border-indigo-600 border-t-transparent rounded-full animate-spin" />
          <p className="text-sm">Loading…</p>
        </div>
      </div>
    );
  }

  // ── Not authenticated ──────────────────────────────────────────────────────
  if (!profile) {
    return (
      <>
        <LoginPage onLoginSuccess={handleLoginSuccess} />
        <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      </>
    );
  }

  // ── Authenticated layout ───────────────────────────────────────────────────
  const orgId = profile.organization?.id || profile.organizations?.[0]?.id || '';
  const orgName = profile.organization?.name || profile.organizations?.[0]?.name || 'My Organization';
  const userEmail = profile.user.email;
  const userName = profile.user.full_name || userEmail;
  const role = profile.role || 'org_admin';

  const env = currentEnv;
  const envId = env?.id || '';
  const envName = env?.name || '';
  const trustDomain = env?.trust_domain || 'example.com';

  const renderPage = () => {
    switch (page) {
      case 'policies':
        return (
          <PoliciesPage
            key={envId}
            envId={envId}
            envName={envName}
            trustDomain={trustDomain}
            role={role}
            onToast={addToast}
          />
        );
      case 'telemetry':
        return (
          <TelemetryPage
            key={envId}
            envId={envId}
            envName={envName}
            role={role}
            onToast={addToast}
          />
        );
      case 'workloads':
        return (
          <WorkloadsPage
            key={envId}
            envId={envId}
            envName={envName}
            trustDomain={trustDomain}
            role={role}
            onToast={addToast}
          />
        );
      case 'audit':
        return <AuditPage role={role} onToast={addToast} />;
      case 'team':
        return (
          <TeamPage
            orgId={orgId}
            currentUserId={profile.user.id}
            role={role}
            onToast={addToast}
          />
        );
      case 'settings':
        return (
          <SettingsPage
            orgName={orgName}
            userEmail={userEmail}
            fullName={userName}
            role={role}
            plan={profile.organization?.plan || profile.organizations?.[0]?.plan || 'starter'}
            onToast={addToast}
          />
        );
    }
  };

  return (
    <>
      {/* Sidebar (drawer on mobile, fixed on desktop) */}
      <Sidebar
        currentPage={page}
        onNavigate={(p) => {
          setPage(p);
          setMobileNavOpen(false);
        }}
        orgName={orgName}
        userEmail={userEmail}
        role={role}
        onLogout={handleLogout}
        isOpenMobile={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      {/* Main content area */}
      <div className="flex flex-col h-screen overflow-hidden w-full md:pl-[220px] pt-[56px]">
        <Topbar
          page={page}
          role={role}
          allRoles={allRoles}
          envName={envName || undefined}
          onRoleSwitch={handleRoleSwitch}
          onRefresh={handleRefresh}
          refreshing={refreshing}
          onToggleMobileNav={() => setMobileNavOpen(prev => !prev)}
        />

        {/* Environment selector (if multiple envs) */}
        {envs.length > 1 && (
          <div className="flex items-center gap-2 px-4 md:px-6 py-2 border-b border-slate-700/40 bg-[#0F1117] overflow-x-auto">
            <span className="text-xs text-slate-500 whitespace-nowrap">Environment:</span>
            <div className="flex gap-1 flex-shrink-0">
              {envs.map(e => (
                <button
                  key={e.id}
                  onClick={() => setCurrentEnv(e)}
                  className={`text-xs px-2.5 py-1 rounded-md transition-colors whitespace-nowrap ${
                    e.id === envId
                      ? 'bg-indigo-600/20 text-indigo-300 font-medium'
                      : 'text-slate-500 hover:text-slate-300 hover:bg-white/5'
                  }`}
                >
                  {e.name}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Page content */}
        <div className="flex-1 overflow-hidden min-w-0">
          {renderPage()}
        </div>
      </div>

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}
