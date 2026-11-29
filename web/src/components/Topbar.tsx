import { useState } from 'react';
import { RefreshCw, ChevronDown, Check } from 'lucide-react';
import { Page } from './Sidebar';

interface TopbarProps {
  page: Page;
  role: string;
  allRoles: string[];
  envName?: string;
  onRoleSwitch: (role: string) => Promise<void>;
  onRefresh: () => void;
  refreshing: boolean;
  toast?: { id: number; message: string; type: 'success' | 'error' | 'info' } | null;
}

const PAGE_LABELS: Record<Page, string> = {
  policies:  'Policy Governance',
  telemetry: 'Threat Telemetry',
  workloads: 'Workloads',
  audit:     'Audit Ledger',
  team:      'Team',
  settings:  'Settings',
};

const ROLE_LABELS: Record<string, string> = {
  security_admin:   'Security Admin',
  policy_approver:  'Policy Approver',
  auditor:          'Auditor',
  org_admin:        'Org Admin',
  org_owner:        'Org Owner',
  platform_admin:   'Platform Admin',
};

export default function Topbar({ page, role, allRoles, envName, onRoleSwitch, onRefresh, refreshing, toast }: TopbarProps) {
  const [roleOpen, setRoleOpen] = useState(false);
  const [switching, setSwitching] = useState(false);

  const handleSwitch = async (r: string) => {
    if (r === role) { setRoleOpen(false); return; }
    setSwitching(true);
    setRoleOpen(false);
    try { await onRoleSwitch(r); } finally { setSwitching(false); }
  };

  return (
    <header
      style={{ height: 'var(--topbar-h)', left: 'var(--sidebar-w)' }}
      className="fixed top-0 right-0 flex items-center justify-between px-5 border-b border-slate-700/60 bg-[#0F1117]/95 backdrop-blur-sm z-20"
    >
      {/* Left: breadcrumb */}
      <div className="flex items-center gap-2 text-sm">
        <span className="text-slate-500 font-medium">SecureMesh</span>
        <span className="text-slate-700">/</span>
        <span className="text-slate-200 font-medium">{PAGE_LABELS[page]}</span>
        {envName && (
          <>
            <span className="text-slate-700">/</span>
            <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-mono">{envName}</span>
          </>
        )}
      </div>

      {/* Right: role switcher + refresh + toast */}
      <div className="flex items-center gap-3">
        {/* Toast notification */}
        {toast && (
          <div className={`text-xs px-3 py-1.5 rounded-md border animate-pulse ${
            toast.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' :
            toast.type === 'success' ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400' :
            'bg-blue-500/10 border-blue-500/30 text-blue-400'
          }`}>
            {toast.message.length > 60 ? toast.message.slice(0, 60) + '…' : toast.message}
          </div>
        )}

        {/* Refresh */}
        <button
          onClick={onRefresh}
          disabled={refreshing}
          className="btn-ghost p-1.5 rounded-md"
          title="Refresh data"
        >
          <RefreshCw size={15} className={refreshing ? 'animate-spin' : ''} />
        </button>

        {/* Role switcher */}
        <div className="relative">
          <button
            onClick={() => setRoleOpen(o => !o)}
            disabled={switching}
            className="flex items-center gap-2 px-3 py-1.5 rounded-md bg-slate-800 border border-slate-600 text-sm text-slate-200 hover:border-indigo-500 transition-colors"
          >
            <span className="w-1.5 h-1.5 rounded-full bg-indigo-400 flex-shrink-0" />
            <span>{ROLE_LABELS[role] || role}</span>
            <ChevronDown size={13} className={`text-slate-500 transition-transform ${roleOpen ? 'rotate-180' : ''}`} />
          </button>

          {roleOpen && (
            <>
              <div className="fixed inset-0 z-40" onClick={() => setRoleOpen(false)} />
              <div className="absolute right-0 top-full mt-1 w-48 bg-slate-800 border border-slate-600 rounded-lg shadow-xl z-50 py-1 overflow-hidden">
                {allRoles.map(r => (
                  <button
                    key={r}
                    onClick={() => handleSwitch(r)}
                    className="w-full flex items-center gap-2 px-3 py-2 text-sm text-slate-300 hover:bg-white/5 hover:text-white transition-colors"
                  >
                    {r === role && <Check size={13} className="text-indigo-400 flex-shrink-0" />}
                    {r !== role && <span className="w-[13px] flex-shrink-0" />}
                    {ROLE_LABELS[r] || r}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
