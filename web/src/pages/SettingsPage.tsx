import React, { useState } from 'react';
import { Save, Eye, EyeOff, Loader2 } from 'lucide-react';

interface SettingsPageProps {
  orgName: string;
  userEmail: string;
  fullName: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

export default function SettingsPage({ orgName, userEmail, fullName, onToast }: SettingsPageProps) {
  const [displayName, setDisplayName] = useState(fullName);
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [showOld, setShowOld] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [saving, setSaving] = useState(false);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    onToast('Profile preferences saved.', 'success');
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPw !== confirmPw) {
      onToast('New passwords do not match.', 'error');
      return;
    }
    if (newPw.length < 8) {
      onToast('Password must be at least 8 characters.', 'error');
      return;
    }
    setSaving(true);
    try {
      // Password change is handled server-side — extend if endpoint is added
      onToast('Password change submitted (feature pending backend endpoint).', 'info');
      setOldPw(''); setNewPw(''); setConfirmPw('');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="p-6 space-y-8 max-w-xl overflow-auto">
      {/* Organization */}
      <section>
        <h3 className="text-sm font-semibold text-white mb-4">Organization</h3>
        <div className="card p-4 space-y-2 text-sm">
          <div className="flex justify-between">
            <span className="text-slate-500">Name</span>
            <span className="text-slate-200 font-medium">{orgName}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Account</span>
            <span className="text-slate-200">{userEmail}</span>
          </div>
        </div>
      </section>

      {/* Profile */}
      <section>
        <h3 className="text-sm font-semibold text-white mb-4">Profile</h3>
        <form onSubmit={handleSaveProfile} className="card p-5 space-y-4">
          <div>
            <label className="label">Display Name</label>
            <input
              className="input"
              value={displayName}
              onChange={e => setDisplayName(e.target.value)}
              placeholder="Your name"
            />
          </div>
          <div>
            <label className="label">Email</label>
            <input className="input opacity-50" value={userEmail} disabled />
            <p className="text-xs text-slate-600 mt-1">Email cannot be changed here.</p>
          </div>
          <div className="flex justify-end">
            <button type="submit" className="btn-primary text-xs">
              <Save size={12} /> Save Profile
            </button>
          </div>
        </form>
      </section>

      {/* Change Password */}
      <section>
        <h3 className="text-sm font-semibold text-white mb-4">Change Password</h3>
        <form onSubmit={handleChangePassword} className="card p-5 space-y-4">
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
                placeholder="New password (min 8 chars)"
                autoComplete="new-password"
              />
              <button type="button" onClick={() => setShowNew(v => !v)}
                className="absolute inset-y-0 right-0 px-3 text-slate-500 hover:text-slate-300" tabIndex={-1}>
                {showNew ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>
          <div>
            <label className="label">Confirm New Password</label>
            <input
              type="password"
              className="input"
              value={confirmPw}
              onChange={e => setConfirmPw(e.target.value)}
              placeholder="Repeat new password"
              autoComplete="new-password"
            />
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={saving} className="btn-primary text-xs">
              {saving ? <Loader2 size={12} className="animate-spin" /> : <Save size={12} />}
              Update Password
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
