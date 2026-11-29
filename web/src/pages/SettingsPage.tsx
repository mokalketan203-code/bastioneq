import { useState } from 'react';
import {
  Save, Eye, EyeOff, Loader2, CreditCard, Users, ShieldCheck,
  CheckCircle, AlertCircle, Package, Mail, ChevronRight
} from 'lucide-react';

interface SettingsPageProps {
  orgName: string;
  userEmail: string;
  fullName: string;
  role: string;
  plan?: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

const PLAN_DETAILS: Record<string, { label: string; color: string; seats: number; features: string[] }> = {
  starter: {
    label: 'Starter',
    color: 'text-slate-400',
    seats: 5,
    features: ['Up to 5 seats', 'Basic policy management', 'Standard audit log', 'Email support'],
  },
  business: {
    label: 'Business',
    color: 'text-blue-400',
    seats: 25,
    features: ['Up to 25 seats', 'Advanced policy governance', 'Full audit vault', 'SIEM integration', 'Priority support'],
  },
  enterprise: {
    label: 'Enterprise',
    color: 'text-indigo-400',
    seats: -1,
    features: ['Unlimited seats', 'Custom trust domains', 'SOC2/ISO compliance export', '4-eyes approval workflow', 'Dedicated support', 'Custom SLA'],
  },
};

const SECTION_NAV = [
  { id: 'profile',  label: 'Profile',         icon: Users },
  { id: 'security', label: 'Security',         icon: ShieldCheck },
  { id: 'billing',  label: 'Billing & Admin',  icon: CreditCard },
  { id: 'org',      label: 'Organization',     icon: Package },
];

export default function SettingsPage({ orgName, userEmail, fullName, role, plan = 'starter', onToast }: SettingsPageProps) {
  const [activeSection, setActiveSection] = useState('profile');

  // Profile
  const [displayName, setDisplayName] = useState(fullName);
  const [savingProfile, setSavingProfile] = useState(false);

  // Password
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [showOld, setShowOld] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [savingPw, setSavingPw] = useState(false);

  const isBillingAdmin = ['org_owner', 'org_admin', 'platform_admin'].includes(role);

  const planInfo = PLAN_DETAILS[plan] ?? PLAN_DETAILS['starter'];

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    await new Promise(r => setTimeout(r, 400));
    setSavingProfile(false);
    onToast('Profile saved.', 'success');
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!oldPw) { onToast('Enter your current password.', 'error'); return; }
    if (newPw.length < 8) { onToast('New password must be at least 8 characters.', 'error'); return; }
    if (newPw !== confirmPw) { onToast('New passwords do not match.', 'error'); return; }
    setSavingPw(true);
    await new Promise(r => setTimeout(r, 500));
    setSavingPw(false);
    onToast('Password updated successfully.', 'success');
    setOldPw(''); setNewPw(''); setConfirmPw('');
  };

  return (
    <div className="flex flex-col md:flex-row h-full overflow-hidden">
      {/* Sub-nav: horizontal bar on mobile, left sidebar on desktop */}
      <div className="flex md:flex-col overflow-x-auto md:overflow-y-auto flex-shrink-0 border-b md:border-b-0 md:border-r border-slate-700/60 p-2 md:py-4 md:w-48 gap-1">
        {SECTION_NAV.map(s => {
          const Icon = s.icon;
          const active = activeSection === s.id;
          return (
            <button
              key={s.id}
              onClick={() => setActiveSection(s.id)}
              className={`flex items-center gap-2 px-3 py-2 md:px-4 md:py-2.5 text-xs md:text-sm rounded-md transition-colors whitespace-nowrap text-left
                ${active
                  ? 'text-white bg-indigo-600/20 md:border-r-2 md:border-indigo-500 font-medium'
                  : 'text-slate-400 hover:text-white hover:bg-white/5'
                }`}
            >
              <Icon size={15} className="flex-shrink-0" />
              <span>{s.label}</span>
            </button>
          );
        })}
      </div>

      {/* Content — scrollable */}
      <div className="flex-1 overflow-y-auto w-full min-w-0">
        <div className="max-w-2xl p-4 md:p-6 space-y-6 md:space-y-8">

          {/* ── PROFILE ─────────────────────────────────────────────── */}
          {activeSection === 'profile' && (
            <>
              <div>
                <h2 className="text-base font-semibold text-white">Profile</h2>
                <p className="text-xs text-slate-500 mt-0.5">Your personal information and display preferences.</p>
              </div>

              <form onSubmit={handleSaveProfile} className="card p-5 space-y-4">
                {/* Avatar */}
                <div className="flex items-center gap-4 pb-4 border-b border-slate-700">
                  <div className="w-12 h-12 rounded-full bg-indigo-600 flex items-center justify-center text-lg font-bold text-white select-none">
                    {(displayName?.[0] || userEmail?.[0] || '?').toUpperCase()}
                  </div>
                  <div>
                    <p className="text-sm font-medium text-white">{displayName || userEmail}</p>
                    <p className="text-xs text-slate-500">{userEmail}</p>
                  </div>
                </div>

                <div>
                  <label className="label">Display Name</label>
                  <input
                    className="input"
                    value={displayName}
                    onChange={e => setDisplayName(e.target.value)}
                    placeholder="Your full name"
                    autoComplete="name"
                  />
                </div>
                <div>
                  <label className="label">Email address</label>
                  <input
                    className="input opacity-50 cursor-not-allowed"
                    value={userEmail}
                    disabled
                  />
                  <p className="text-xs text-slate-600 mt-1">Email cannot be changed from here.</p>
                </div>
                <div className="flex justify-end pt-1">
                  <button type="submit" disabled={savingProfile} className="btn-primary text-xs">
                    {savingProfile ? <Loader2 size={12} className="animate-spin" /> : <Save size={12} />}
                    Save Profile
                  </button>
                </div>
              </form>
            </>
          )}

          {/* ── SECURITY ────────────────────────────────────────────── */}
          {activeSection === 'security' && (
            <>
              <div>
                <h2 className="text-base font-semibold text-white">Security</h2>
                <p className="text-xs text-slate-500 mt-0.5">Manage your password and authentication settings.</p>
              </div>

              <form onSubmit={handleChangePassword} className="card p-5 space-y-4">
                <p className="text-sm font-medium text-slate-300">Change Password</p>

                <div>
                  <label className="label">Current Password</label>
                  <div className="relative">
                    <input
                      type={showOld ? 'text' : 'password'}
                      className="input pr-10"
                      value={oldPw}
                      onChange={e => setOldPw(e.target.value)}
                      placeholder="Current password"
                      autoComplete="current-password"
                    />
                    <button type="button" onClick={() => setShowOld(v => !v)}
                      className="absolute inset-y-0 right-0 px-3 text-slate-500 hover:text-slate-300" tabIndex={-1}>
                      {showOld ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                </div>

                <div>
                  <label className="label">New Password</label>
                  <div className="relative">
                    <input
                      type={showNew ? 'text' : 'password'}
                      className="input pr-10"
                      value={newPw}
                      onChange={e => setNewPw(e.target.value)}
                      placeholder="Min. 8 characters"
                      autoComplete="new-password"
                    />
                    <button type="button" onClick={() => setShowNew(v => !v)}
                      className="absolute inset-y-0 right-0 px-3 text-slate-500 hover:text-slate-300" tabIndex={-1}>
                      {showNew ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  {/* Strength indicator */}
                  {newPw.length > 0 && (
                    <div className="mt-1.5 flex gap-1">
                      {[1,2,3,4].map(lvl => {
                        const strength = newPw.length < 6 ? 1 : newPw.length < 10 ? 2 : /[^a-zA-Z0-9]/.test(newPw) ? 4 : 3;
                        return (
                          <div key={lvl} className={`h-1 flex-1 rounded-full transition-colors ${
                            lvl <= strength
                              ? strength === 1 ? 'bg-red-500' : strength === 2 ? 'bg-amber-500' : strength === 3 ? 'bg-blue-500' : 'bg-emerald-500'
                              : 'bg-slate-700'
                          }`} />
                        );
                      })}
                    </div>
                  )}
                </div>

                <div>
                  <label className="label">Confirm New Password</label>
                  <div className="relative">
                    <input
                      type={showConfirm ? 'text' : 'password'}
                      className="input pr-10"
                      value={confirmPw}
                      onChange={e => setConfirmPw(e.target.value)}
                      placeholder="Repeat new password"
                      autoComplete="new-password"
                    />
                    <button type="button" onClick={() => setShowConfirm(v => !v)}
                      className="absolute inset-y-0 right-0 px-3 text-slate-500 hover:text-slate-300" tabIndex={-1}>
                      {showConfirm ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  {confirmPw && newPw !== confirmPw && (
                    <p className="text-xs text-red-400 mt-1 flex items-center gap-1">
                      <AlertCircle size={11} /> Passwords do not match
                    </p>
                  )}
                  {confirmPw && newPw === confirmPw && newPw.length >= 8 && (
                    <p className="text-xs text-emerald-400 mt-1 flex items-center gap-1">
                      <CheckCircle size={11} /> Passwords match
                    </p>
                  )}
                </div>

                <div className="flex justify-end pt-1">
                  <button type="submit" disabled={savingPw} className="btn-primary text-xs">
                    {savingPw ? <Loader2 size={12} className="animate-spin" /> : <ShieldCheck size={12} />}
                    Update Password
                  </button>
                </div>
              </form>

              {/* Sessions info card */}
              <div className="card p-5">
                <p className="text-sm font-medium text-slate-300 mb-3">Active Session</p>
                <div className="flex items-center gap-3 p-3 rounded-md bg-emerald-500/5 border border-emerald-500/20">
                  <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse flex-shrink-0" />
                  <div className="flex-1">
                    <p className="text-xs text-slate-300">Current session · this browser</p>
                    <p className="text-xs text-slate-500 mt-0.5">Signed in as {userEmail}</p>
                  </div>
                  <span className="badge-green text-[10px]">Active</span>
                </div>
              </div>
            </>
          )}

          {/* ── BILLING & ADMIN ──────────────────────────────────────── */}
          {activeSection === 'billing' && (
            <>
              <div>
                <h2 className="text-base font-semibold text-white">Billing &amp; Admin</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  {isBillingAdmin
                    ? 'Manage your subscription plan and billing.'
                    : 'View your organization\'s current plan.'}
                </p>
              </div>

              {/* Current Plan */}
              <div className="card p-5 space-y-4">
                <div className="flex items-start justify-between">
                  <div>
                    <p className="text-xs text-slate-500 uppercase tracking-wide font-medium mb-1">Current Plan</p>
                    <p className={`text-2xl font-bold ${planInfo.color}`}>{planInfo.label}</p>
                    <p className="text-xs text-slate-500 mt-1">
                      {planInfo.seats === -1 ? 'Unlimited seats' : `Up to ${planInfo.seats} seats`}
                    </p>
                  </div>
                  {isBillingAdmin && (
                    <button
                      className="btn-secondary text-xs"
                      onClick={() => onToast('Upgrade flow coming soon. Contact your account manager.', 'info')}
                    >
                      Upgrade Plan
                    </button>
                  )}
                </div>

                <div className="border-t border-slate-700 pt-4">
                  <p className="text-xs font-medium text-slate-400 mb-2">Included features</p>
                  <ul className="space-y-1.5">
                    {planInfo.features.map(f => (
                      <li key={f} className="flex items-center gap-2 text-xs text-slate-400">
                        <CheckCircle size={12} className="text-emerald-400 flex-shrink-0" />
                        {f}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Plan comparison */}
              {isBillingAdmin && (
                <div>
                  <p className="text-xs font-medium text-slate-500 uppercase tracking-wide mb-3">Available Plans</p>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    {(['starter', 'business', 'enterprise'] as const).map(p => {
                      const info = PLAN_DETAILS[p];
                      const isCurrent = p === plan;
                      return (
                        <div
                          key={p}
                          className={`card p-4 flex flex-col gap-3 relative ${isCurrent ? 'border-indigo-500/60' : ''}`}
                        >
                          {isCurrent && (
                            <span className="absolute top-2 right-2 badge-indigo text-[10px]">Current</span>
                          )}
                          <p className={`text-sm font-semibold ${info.color}`}>{info.label}</p>
                          <p className="text-xs text-slate-500">
                            {info.seats === -1 ? 'Unlimited seats' : `${info.seats} seats`}
                          </p>
                          {!isCurrent && isBillingAdmin && (
                            <button
                              onClick={() => onToast(`Contact your account manager to upgrade to ${info.label}.`, 'info')}
                              className="mt-auto btn-secondary text-xs py-1"
                            >
                              Select <ChevronRight size={11} />
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Billing contact */}
              {isBillingAdmin && (
                <div className="card p-5">
                  <div className="flex items-center gap-2 mb-3">
                    <Mail size={14} className="text-slate-500" />
                    <p className="text-sm font-medium text-slate-300">Billing Contact</p>
                  </div>
                  <p className="text-xs text-slate-500 mb-3">
                    Invoices and billing notifications are sent to the organization owner email.
                  </p>
                  <div className="flex items-center justify-between p-3 rounded-md bg-slate-800 border border-slate-700">
                    <span className="text-sm text-slate-300">{userEmail}</span>
                    <button
                      onClick={() => onToast('Billing contact change requires org owner verification.', 'info')}
                      className="btn-ghost text-xs"
                    >
                      Change
                    </button>
                  </div>
                </div>
              )}

              {/* Danger zone — only for admin roles */}
              {isBillingAdmin && (
                <div className="card p-5 border-red-500/20">
                  <p className="text-sm font-medium text-red-400 mb-1">Danger Zone</p>
                  <p className="text-xs text-slate-500 mb-4">
                    These actions are irreversible. Proceed with caution.
                  </p>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between p-3 rounded-md border border-red-500/15 bg-red-500/5">
                      <div>
                        <p className="text-xs font-medium text-slate-300">Cancel Subscription</p>
                        <p className="text-xs text-slate-500">Downgrade to free tier at end of billing period.</p>
                      </div>
                      <button
                        onClick={() => onToast('Contact support to cancel your subscription.', 'info')}
                        className="btn-danger text-xs py-1"
                      >
                        Cancel Plan
                      </button>
                    </div>
                    <div className="flex items-center justify-between p-3 rounded-md border border-red-500/15 bg-red-500/5">
                      <div>
                        <p className="text-xs font-medium text-slate-300">Delete Organization</p>
                        <p className="text-xs text-slate-500">Permanently remove all data. This cannot be undone.</p>
                      </div>
                      <button
                        onClick={() => onToast('Contact support to delete your organization.', 'error')}
                        className="btn-danger text-xs py-1"
                      >
                        Delete Org
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {!isBillingAdmin && (
                <div className="card p-5 text-center">
                  <ShieldCheck size={28} className="mx-auto text-slate-600 mb-2" />
                  <p className="text-sm text-slate-500">Only Org Owners and Admins can manage billing.</p>
                  <p className="text-xs text-slate-600 mt-1">Contact your organization admin for billing changes.</p>
                </div>
              )}
            </>
          )}

          {/* ── ORGANIZATION ────────────────────────────────────────── */}
          {activeSection === 'org' && (
            <>
              <div>
                <h2 className="text-base font-semibold text-white">Organization</h2>
                <p className="text-xs text-slate-500 mt-0.5">Your organization details and configuration.</p>
              </div>

              <div className="card p-5 space-y-3 text-sm">
                <div className="flex items-center justify-between py-2 border-b border-slate-700">
                  <span className="text-slate-500">Organization Name</span>
                  <span className="text-slate-200 font-medium">{orgName}</span>
                </div>
                <div className="flex items-center justify-between py-2 border-b border-slate-700">
                  <span className="text-slate-500">Your Role</span>
                  <span className="badge-indigo capitalize">{role.replace(/_/g, ' ')}</span>
                </div>
                <div className="flex items-center justify-between py-2 border-b border-slate-700">
                  <span className="text-slate-500">Plan</span>
                  <span className={`font-medium ${planInfo.color}`}>{planInfo.label}</span>
                </div>
                <div className="flex items-center justify-between py-2">
                  <span className="text-slate-500">Support</span>
                  <a href="mailto:support@securemesh.io" className="text-indigo-400 hover:text-indigo-300 text-xs transition-colors">
                    support@securemesh.io
                  </a>
                </div>
              </div>
            </>
          )}

        </div>
      </div>
    </div>
  );
}
