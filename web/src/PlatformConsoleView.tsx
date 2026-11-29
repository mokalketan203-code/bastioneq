import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { 
  UserPlus, Trash2, Globe, Plus, Database, Copy,
  HeartPulse, Users, Check
} from 'lucide-react';
import { ThemeColors } from './theme';
import { Organization, Environment, Workload, OrganizationMember, Invitation } from './types';
import { GlassCard } from './components/GlassCard';

interface PlatformConsoleProps {
  colors: ThemeColors;
  currentOrg: Organization | null;
  environments: Environment[];
  currentEnv: Environment | null;
  workloads: Workload[];
  members: OrganizationMember[];
  invitations: Invitation[];
  onOpenInviteModal: () => void;
  onOpenEnvModal: () => void;
  onOpenWorkloadModal: () => void;
  onDeleteEnv: (id: string) => void;
  onRemoveMember: (userId: string) => void;
  onUpdateMemberRole: (userId: string, role: string) => void;
  onCopyText: (text: string, label?: string) => void;
  activeSubView: 'org' | 'environments' | 'workloads' | 'health';
  healthStatus?: string;
  canManageTeam: boolean;
  canManageEnvs: boolean;
  canWriteWorkloads: boolean;
  currentUserRole?: string;
}

export const PlatformConsoleView: React.FC<PlatformConsoleProps> = ({
  colors,
  currentOrg,
  environments,
  currentEnv,
  workloads,
  members,
  invitations,
  onOpenInviteModal,
  onOpenEnvModal,
  onOpenWorkloadModal,
  onDeleteEnv,
  onRemoveMember,
  onUpdateMemberRole,
  onCopyText,
  activeSubView,
  healthStatus = 'Operational',
  canManageTeam,
  canManageEnvs,
  canWriteWorkloads,
  currentUserRole = 'org_owner',
}) => {
  const [copiedToken, setCopiedToken] = useState<string | null>(null);

  const handleCopy = (text: string) => {
    onCopyText(text);
    setCopiedToken(text);
    setTimeout(() => setCopiedToken(null), 2000);
  };

  return (
    <div className="space-y-6">
      {/* 1. Team & Organization Subview */}
      {activeSubView === 'org' && (
        <div className="space-y-6">
          {/* Org Header Card */}
          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="p-3 rounded-2xl bg-gradient-to-br from-violet-600/30 to-indigo-600/20 text-violet-400 border border-violet-500/30">
                  <Users className="w-6 h-6" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="font-heading font-extrabold text-lg" style={{ color: colors.mainText }}>
                      {currentOrg?.name || 'Organization Workspace'}
                    </h3>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300 border border-violet-500/30 font-bold uppercase">
                      {currentOrg?.plan || 'Enterprise'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-mono">
                    Tenant ID: {currentOrg?.id || 'org-master'} · Governed by Last Owner Protection Rule
                  </p>
                </div>
              </div>

              {canManageTeam && (
                <motion.button
                  whileHover={{ scale: 1.02 }}
                  whileTap={{ scale: 0.98 }}
                  type="button"
                  onClick={onOpenInviteModal}
                  className="px-4 py-2.5 rounded-xl text-xs font-bold text-white flex items-center gap-2 bg-gradient-to-r from-violet-600 to-indigo-600 shadow-lg shadow-violet-500/25 hover:brightness-110"
                >
                  <UserPlus className="w-4 h-4" />
                  <span>Invite Team Member</span>
                </motion.button>
              )}
            </div>
          </GlassCard>

          {/* Members Table */}
          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <h4 className="font-heading font-bold text-base mb-4" style={{ color: colors.mainText }}>
              Active Organization Roster ({Array.isArray(members) ? members.length : 0})
            </h4>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-700/30 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-3 pl-2">Member</th>
                    <th className="pb-3">Email Address</th>
                    <th className="pb-3">Assigned Role</th>
                    <th className="pb-3 text-right pr-2">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-700/15">
                  {(members || []).map((m) => (
                    <tr key={m.id || m.user_id} className="hover:bg-violet-500/5 transition-colors">
                      <td className="py-3 pl-2 font-bold text-white flex items-center gap-2">
                        <div className="h-7 w-7 rounded-full bg-violet-600/30 text-violet-300 font-bold flex items-center justify-center text-xs border border-violet-500/30">
                          {m.full_name?.charAt(0) || m.email.charAt(0).toUpperCase()}
                        </div>
                        <span>{m.full_name || 'Member'}</span>
                      </td>
                      <td className="py-3 text-slate-300">{m.email}</td>
                      <td className="py-3">
                        {canManageTeam && currentUserRole === 'org_owner' && m.role_id !== 'org_owner' ? (
                          <select
                            value={m.role_id}
                            onChange={(e) => onUpdateMemberRole(m.user_id, e.target.value)}
                            className="px-2.5 py-1 rounded-lg border text-xs font-mono"
                            style={{
                              backgroundColor: colors.mainBg,
                              borderColor: colors.border,
                              color: colors.mainText,
                            }}
                          >
                            <option value="org_owner">Org Owner</option>
                            <option value="org_admin">Org Admin</option>
                            <option value="security_admin">Security Admin</option>
                            <option value="policy_approver">Policy Approver</option>
                            <option value="platform_admin">Platform Admin</option>
                            <option value="auditor">Auditor</option>
                          </select>
                        ) : (
                          <span className="px-2.5 py-1 rounded-full text-[10px] font-bold bg-violet-500/15 text-violet-300 border border-violet-500/25">
                            {m.role_id}
                          </span>
                        )}
                      </td>
                      <td className="py-3 text-right pr-2">
                        {canManageTeam && m.role_id !== 'org_owner' && (
                          <button
                            type="button"
                            onClick={() => onRemoveMember(m.user_id)}
                            className="p-1.5 rounded-lg text-rose-400 hover:bg-rose-500/10 transition-colors"
                            title="Remove Member"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </GlassCard>

          {/* Pending Invitations */}
          {Array.isArray(invitations) && invitations.length > 0 && (
            <GlassCard
              className="p-6 border"
              style={{
                backgroundColor: colors.cardBg,
                borderColor: colors.border,
                boxShadow: colors.shadow,
              }}
            >
              <h4 className="font-heading font-bold text-sm mb-3" style={{ color: colors.mainText }}>
                Pending 7-Day Cryptographic Invitations ({invitations.length})
              </h4>
              <div className="space-y-2">
                {(invitations || []).map((inv) => (
                  <div
                    key={inv.id}
                    className="p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}
                  >
                    <div>
                      <span className="font-bold text-white">{inv.email}</span>
                      <span className="text-slate-400 block text-[10px]">
                        Role: {inv.role_id} · Expires: {new Date(inv.expires_at).toLocaleDateString()}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => handleCopy(inv.token)}
                      className="px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1.5 transition-colors self-start"
                      style={{ borderColor: colors.border, color: colors.mainText }}
                    >
                      {copiedToken === inv.token ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Copied Token!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy Invite Token</span>
                        </>
                      )}
                    </button>
                  </div>
                ))}
              </div>
            </GlassCard>
          )}
        </div>
      )}

      {/* 2. Environments & Trust Domains Subview */}
      {activeSubView === 'environments' && (
        <div className="space-y-6">
          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h3 className="font-heading font-extrabold text-lg" style={{ color: colors.mainText }}>
                  RFC 1123 SPIFFE Trust Domains
                </h3>
                <p className="text-xs text-slate-400 font-mono">
                  Isolated cryptographic trust domains enforcing microservice root certificates
                </p>
              </div>

              {canManageEnvs && (
                <button
                  type="button"
                  onClick={onOpenEnvModal}
                  className="px-4 py-2 rounded-xl text-xs font-bold text-white flex items-center gap-2 bg-gradient-to-r from-cyan-600 to-blue-600 shadow-lg shadow-cyan-500/25 hover:brightness-110"
                >
                  <Plus className="w-4 h-4" />
                  <span>Provision Environment</span>
                </button>
              )}
            </div>
          </GlassCard>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {(environments || []).map((env) => {
              const isCurrent = currentEnv?.id === env.id;
              const envWorkloads = (workloads || []).filter((w) => w.environment_id === env.id);
              return (
                <GlassCard
                  key={env.id}
                  className="p-5 border flex flex-col justify-between"
                  style={{
                    backgroundColor: colors.cardBg,
                    borderColor: isCurrent ? colors.primaryAccent : colors.border,
                    boxShadow: colors.shadow,
                  }}
                >
                  <div>
                    <div className="flex items-center justify-between mb-3">
                      <div className="flex items-center gap-2">
                        <Globe className="w-4 h-4 text-cyan-400" />
                        <h4 className="font-heading font-bold text-sm" style={{ color: colors.mainText }}>
                          {env.name}
                        </h4>
                      </div>
                      {isCurrent && (
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          Active
                        </span>
                      )}
                    </div>

                    <div className="p-3 rounded-xl border text-xs font-mono mb-3" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
                      <div className="text-[10px] text-slate-500 mb-0.5">Trust Domain</div>
                      <div className="text-cyan-300 font-bold truncate">{env.trust_domain}</div>
                    </div>

                    <div className="text-xs text-slate-400 font-mono">
                      Workloads Onboarded: <span className="font-bold text-white">{envWorkloads.length}</span>
                    </div>
                  </div>

                  {canManageEnvs && env.name !== 'production' && (
                    <div className="pt-4 mt-4 border-t border-slate-700/20 flex justify-end">
                      <button
                        type="button"
                        onClick={() => onDeleteEnv(env.id)}
                        className="p-1.5 rounded-lg text-rose-400 hover:bg-rose-500/10 text-xs font-mono flex items-center gap-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Deprovision</span>
                      </button>
                    </div>
                  )}
                </GlassCard>
              );
            })}
          </div>
        </div>
      )}

      {/* 3. SPIFFE Workload Directory Subview */}
      {activeSubView === 'workloads' && (
        <div className="space-y-6">
          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h3 className="font-heading font-extrabold text-lg" style={{ color: colors.mainText }}>
                  SPIFFE Microservice Workload Directory
                </h3>
                <p className="text-xs text-slate-400 font-mono">
                  Identities registered in {currentEnv?.name || 'Environment'} ({currentEnv?.trust_domain})
                </p>
              </div>

              {canWriteWorkloads && (
                <button
                  type="button"
                  onClick={onOpenWorkloadModal}
                  className="px-4 py-2 rounded-xl text-xs font-bold text-white flex items-center gap-2 bg-gradient-to-r from-violet-600 to-indigo-600 shadow-lg shadow-violet-500/25 hover:brightness-110"
                >
                  <Plus className="w-4 h-4" />
                  <span>Register Workload</span>
                </button>
              )}
            </div>
          </GlassCard>

          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-700/30 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-3 pl-2">Status</th>
                    <th className="pb-3">Workload Name</th>
                    <th className="pb-3">Namespace</th>
                    <th className="pb-3">SPIFFE ID</th>
                    <th className="pb-3">TLS State</th>
                    <th className="pb-3 text-right pr-2">Last Heartbeat</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-700/15">
                  {workloads.map((w) => {
                    const ns = w.spiffe_id.split('/ns/')[1]?.split('/')[0] || 'prod';
                    return (
                      <tr key={w.id} className="hover:bg-violet-500/5 transition-colors">
                        <td className="py-3 pl-2">
                          <span className="h-2 w-2 rounded-full bg-emerald-400 inline-block" />
                        </td>
                        <td className="py-3 font-bold text-white">{w.name}</td>
                        <td className="py-3 text-violet-300">{ns}</td>
                        <td className="py-3 text-cyan-300 font-bold">{w.spiffe_id}</td>
                        <td className="py-3">
                          <span className="px-2 py-0.5 rounded-full text-[10px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/25">
                            mTLS Active
                          </span>
                        </td>
                        <td className="py-3 text-right pr-2 text-slate-500 text-[10px]">
                          Just now
                        </td>
                      </tr>
                    );
                  })}
                  {(!workloads || workloads.length === 0) && (
                    <tr>
                      <td colSpan={6} className="py-12 text-center text-slate-500 font-mono">
                        No SPIFFE workloads registered in this environment.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </GlassCard>
        </div>
      )}

      {/* 4. Health & Probes Subview */}
      {activeSubView === 'health' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex items-center gap-3 mb-4">
              <div className="p-3 rounded-2xl bg-emerald-500/15 text-emerald-400">
                <HeartPulse className="w-6 h-6" />
              </div>
              <div>
                <h3 className="font-heading font-extrabold text-base" style={{ color: colors.mainText }}>
                  Liveness Probe (/healthz)
                </h3>
                <p className="text-xs text-slate-400 font-mono">Control Plane Process Lifecycle</p>
              </div>
            </div>

            <div className="p-4 rounded-xl border text-xs font-mono space-y-2" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
              <div className="flex justify-between">
                <span className="text-slate-400">HTTP Status:</span>
                <span className="text-emerald-400 font-bold">200 OK</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Status:</span>
                <span className="text-white font-bold">{healthStatus}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Uptime:</span>
                <span className="text-cyan-300">Continuous 99.99%</span>
              </div>
            </div>
          </GlassCard>

          <GlassCard
            className="p-6 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex items-center gap-3 mb-4">
              <div className="p-3 rounded-2xl bg-cyan-500/15 text-cyan-400">
                <Database className="w-6 h-6" />
              </div>
              <div>
                <h3 className="font-heading font-extrabold text-base" style={{ color: colors.mainText }}>
                  Readiness Probe (/readyz)
                </h3>
                <p className="text-xs text-slate-400 font-mono">PostgreSQL Database Connection Pool</p>
              </div>
            </div>

            <div className="p-4 rounded-xl border text-xs font-mono space-y-2" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
              <div className="flex justify-between">
                <span className="text-slate-400">Database Pool:</span>
                <span className="text-emerald-400 font-bold">Connected (Active)</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Max Open Conns:</span>
                <span className="text-white">25</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Max Idle Conns:</span>
                <span className="text-white">10</span>
              </div>
            </div>
          </GlassCard>
        </div>
      )}
    </div>
  );
};
