import React from 'react';
import {
  ShieldCheck, Activity, Server, BookOpen, Users, Settings, LogOut, ChevronRight, X
} from 'lucide-react';

export type Page = 'policies' | 'telemetry' | 'workloads' | 'audit' | 'team' | 'settings';

interface SidebarProps {
  currentPage: Page;
  onNavigate: (page: Page) => void;
  orgName: string;
  userEmail: string;
  role: string;
  onLogout: () => void;
  isOpenMobile?: boolean;
  onCloseMobile?: () => void;
}

const NAV_ITEMS: { id: Page; label: string; icon: React.ElementType; roles?: string[] }[] = [
  { id: 'policies',  label: 'Policies',      icon: ShieldCheck },
  { id: 'telemetry', label: 'Telemetry',      icon: Activity },
  { id: 'workloads', label: 'Workloads',      icon: Server },
  { id: 'audit',     label: 'Audit Ledger',   icon: BookOpen },
  { id: 'team',      label: 'Team',           icon: Users,
    roles: ['org_admin', 'org_owner', 'platform_admin'] },
];

const ROLE_LABELS: Record<string, string> = {
  security_admin:   'Security Admin',
  policy_approver:  'Policy Approver',
  auditor:          'Auditor',
  org_admin:        'Org Admin',
  org_owner:        'Org Owner',
  platform_admin:   'Platform Admin',
};

export default function Sidebar({
  currentPage,
  onNavigate,
  orgName,
  userEmail,
  role,
  onLogout,
  isOpenMobile = false,
  onCloseMobile
}: SidebarProps) {
  const visibleItems = NAV_ITEMS.filter(item => !item.roles || item.roles.includes(role));

  const handleItemClick = (pageId: Page) => {
    onNavigate(pageId);
    if (onCloseMobile) onCloseMobile();
  };

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpenMobile && (
        <div
          className="fixed inset-0 bg-black/60 backdrop-blur-xs z-30 md:hidden transition-opacity"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Container */}
      <aside
        className={`fixed left-0 top-0 bottom-0 w-[240px] md:w-[220px] flex flex-col bg-[#161B27] border-r border-slate-700/60 z-40 transition-transform duration-200 ease-in-out md:translate-x-0 ${
          isOpenMobile ? 'translate-x-0 shadow-2xl' : '-translate-x-full'
        }`}
      >
        {/* Brand */}
        <div className="flex items-center justify-between px-4 py-4 border-b border-slate-700/60">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-md bg-indigo-600 flex items-center justify-center flex-shrink-0 shadow-sm shadow-indigo-500/20">
              <ShieldCheck size={16} className="text-white" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-white leading-tight truncate">SecureMesh</div>
              <div className="text-[11px] text-slate-500 truncate">{orgName || 'Loading…'}</div>
            </div>
          </div>
          {/* Mobile close button */}
          <button
            onClick={onCloseMobile}
            className="md:hidden p-1 text-slate-400 hover:text-white rounded-md transition-colors"
            aria-label="Close menu"
          >
            <X size={18} />
          </button>
        </div>

        {/* Nav links */}
        <nav className="flex-1 px-2 py-3 overflow-y-auto">
          <div className="mb-1">
            <p className="px-3 py-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500 select-none">
              Navigation
            </p>
          </div>
          {visibleItems.map(item => {
            const Icon = item.icon;
            const active = currentPage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => handleItemClick(item.id)}
                className={`sidebar-link w-full text-left mb-0.5 ${active ? 'active' : ''}`}
              >
                <Icon size={16} className="flex-shrink-0" />
                <span className="flex-1">{item.label}</span>
                {active && <ChevronRight size={12} className="text-indigo-400" />}
              </button>
            );
          })}
        </nav>

        {/* Footer with Settings and User Info */}
        <div className="px-2 pb-3 border-t border-slate-700/60 pt-3 space-y-1">
          <button
            onClick={() => handleItemClick('settings')}
            className={`sidebar-link w-full text-left ${currentPage === 'settings' ? 'active' : ''}`}
          >
            <Settings size={16} className="flex-shrink-0" />
            <span>Settings</span>
          </button>

          {/* User Profile Chip */}
          <div className="flex items-center gap-2.5 px-3 py-2 rounded-md bg-white/[0.03] border border-slate-700/30">
            <div className="w-7 h-7 rounded-full bg-indigo-500 flex items-center justify-center text-xs font-bold text-white flex-shrink-0">
              {(userEmail?.[0] || '?').toUpperCase()}
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-xs font-medium text-slate-200 truncate">{userEmail}</div>
              <div className="text-[10px] text-slate-500 truncate">{ROLE_LABELS[role] || role}</div>
            </div>
            <button
              onClick={onLogout}
              className="text-slate-500 hover:text-red-400 p-1 transition-colors"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
