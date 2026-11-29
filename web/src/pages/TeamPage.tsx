import React, { useEffect, useState, useCallback } from 'react';
import { Plus, Trash2, Mail, Loader2 } from 'lucide-react';
import { api } from '../api';
import { OrganizationMember, Invitation } from '../types';

interface TeamPageProps {
  orgId: string;
  currentUserId: string;
  role: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

const ROLE_OPTIONS = [
  { value: 'security_admin',  label: 'Security Admin' },
  { value: 'policy_approver', label: 'Policy Approver' },
  { value: 'auditor',         label: 'Auditor' },
  { value: 'org_admin',       label: 'Org Admin' },
  { value: 'org_owner',       label: 'Org Owner' },
  { value: 'platform_admin',  label: 'Platform Admin' },
];

const ROLE_LABELS: Record<string, string> = Object.fromEntries(ROLE_OPTIONS.map(r => [r.value, r.label]));

function StatusBadge({ status }: { status: string }) {
  const cls = status === 'active' ? 'badge-green' : status === 'pending' ? 'badge-yellow' : 'badge-gray';
  return <span className={cls}>{status}</span>;
}

export default function TeamPage({ orgId, currentUserId, role, onToast }: TeamPageProps) {
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [loading, setLoading] = useState(true);
  const [showInvite, setShowInvite] = useState(false);
  const [invEmail, setInvEmail] = useState('');
  const [invRole, setInvRole] = useState('auditor');
  const [submitting, setSubmitting] = useState(false);

  const canManage = ['org_admin', 'org_owner', 'platform_admin'].includes(role);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [m, i] = await Promise.all([
        api.listMembers(orgId),
        api.listInvitations(orgId),
      ]);
      setMembers(Array.isArray(m) ? m : []);
      setInvitations(Array.isArray(i) ? i : []);
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [orgId]);

  useEffect(() => { load(); }, [load]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await api.createInvitation(orgId, { email: invEmail, role_id: invRole });
      onToast(`Invitation sent to ${invEmail}.`, 'success');
      setShowInvite(false);
      setInvEmail('');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (invId: string) => {
    try {
      await api.revokeInvitation(orgId, invId);
      onToast('Invitation revoked.', 'info');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    }
  };

  const handleRemoveMember = async (userId: string, email: string) => {
    if (!confirm(`Remove ${email} from the organization?`)) return;
    try {
      await api.removeMember(orgId, userId);
      onToast(`${email} removed.`, 'info');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    }
  };

  const handleUpdateRole = async (userId: string, newRole: string) => {
    try {
      await api.updateMemberRole(orgId, userId, newRole);
      onToast('Role updated.', 'success');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-500">
        <Loader2 size={20} className="animate-spin mr-2" /> Loading team…
      </div>
    );
  }

  return (
    <div className="p-4 md:p-6 space-y-6 md:space-y-8 overflow-auto min-w-0">
      {/* Members */}
      <section>
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Members</h3>
            <p className="text-xs text-slate-500 mt-0.5">{members.length} active members</p>
          </div>
          {canManage && (
            <button onClick={() => setShowInvite(true)} className="btn-primary text-xs md:text-sm">
              <Plus size={14} /> Invite Member
            </button>
          )}
        </div>
        <div className="card overflow-hidden">
          {members.length === 0 ? (
            <div className="flex items-center justify-center h-24 text-slate-500 text-sm">No members.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm min-w-[550px]">
                <thead>
                  <tr className="border-b border-slate-700/60">
                    <th className="text-left px-5 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Member</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Role</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Status</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Joined</th>
                    {canManage && <th className="px-4 py-3" />}
                  </tr>
                </thead>
                <tbody>
                  {members.map(m => (
                    <tr key={m.id} className="table-row-hover border-b border-slate-700/20">
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2.5">
                          <div className="w-7 h-7 rounded-full bg-slate-700 flex items-center justify-center text-xs font-bold text-slate-300">
                            {(m.email?.[0] || '?').toUpperCase()}
                          </div>
                          <div>
                            <div className="font-medium text-slate-200">{m.full_name || m.email}</div>
                            <div className="text-xs text-slate-500">{m.email}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {canManage && m.user_id !== currentUserId ? (
                          <select
                            className="select text-xs py-1 w-36 sm:w-40"
                            value={m.role_id}
                            onChange={e => handleUpdateRole(m.user_id, e.target.value)}
                          >
                            {ROLE_OPTIONS.map(r => <option key={r.value} value={r.value}>{r.label}</option>)}
                          </select>
                        ) : (
                          <span className="text-slate-400 text-xs">{ROLE_LABELS[m.role_id] || m.role_id}</span>
                        )}
                      </td>
                      <td className="px-4 py-3"><StatusBadge status={m.status} /></td>
                      <td className="px-4 py-3 text-xs text-slate-500">
                        {new Date(m.joined_at).toLocaleDateString('en-GB')}
                      </td>
                      {canManage && (
                        <td className="px-4 py-3 text-right">
                          {m.user_id !== currentUserId && (
                            <button onClick={() => handleRemoveMember(m.user_id, m.email)} className="btn-ghost text-red-400 hover:text-red-300 p-1.5" aria-label="Remove member">
                              <Trash2 size={13} />
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* Pending Invitations */}
      {invitations.filter(i => i.status === 'pending').length > 0 && (
        <section>
          <h3 className="text-sm font-semibold text-white mb-4">Pending Invitations</h3>
          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm min-w-[500px]">
                <thead>
                  <tr className="border-b border-slate-700/60">
                    <th className="text-left px-5 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Email</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Role</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Expires</th>
                    {canManage && <th className="px-4 py-3" />}
                  </tr>
                </thead>
                <tbody>
                  {invitations.filter(i => i.status === 'pending').map(inv => (
                    <tr key={inv.id} className="table-row-hover border-b border-slate-700/20">
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2 text-slate-300">
                          <Mail size={13} className="text-slate-500" /> {inv.email}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">{ROLE_LABELS[inv.role_id] || inv.role_id}</td>
                      <td className="px-4 py-3 text-xs text-slate-500">
                        {new Date(inv.expires_at).toLocaleDateString('en-GB')}
                      </td>
                      {canManage && (
                        <td className="px-4 py-3 text-right">
                          <button onClick={() => handleRevoke(inv.id)} className="btn-ghost text-red-400 hover:text-red-300 p-1.5" aria-label="Revoke invite">
                            <Trash2 size={13} />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* Invite Modal */}
      {showInvite && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setShowInvite(false)} />
          <div className="relative card shadow-2xl w-full max-w-sm p-5 sm:p-6">
            <h3 className="font-semibold text-white mb-4 sm:mb-5">Invite Team Member</h3>
            <form onSubmit={handleInvite} className="space-y-4">
              <div>
                <label className="label">Email address *</label>
                <input type="email" className="input" value={invEmail} onChange={e => setInvEmail(e.target.value)} required placeholder="colleague@company.com" />
              </div>
              <div>
                <label className="label">Role *</label>
                <select className="select" value={invRole} onChange={e => setInvRole(e.target.value)}>
                  {ROLE_OPTIONS.map(r => <option key={r.value} value={r.value}>{r.label}</option>)}
                </select>
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowInvite(false)} className="btn-secondary">Cancel</button>
                <button type="submit" disabled={submitting} className="btn-primary">
                  {submitting ? <Loader2 size={14} className="animate-spin" /> : <Mail size={14} />}
                  Send Invite
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
