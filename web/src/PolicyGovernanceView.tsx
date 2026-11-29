import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { 
  Terminal, History, RotateCcw, Lock, ArrowRight, Edit3, Plus,
  GitPullRequest, CheckCircle2, ShieldCheck, Copy, Check
} from 'lucide-react';
import { ThemeColors } from './theme';
import { Policy, PolicyVersion, EnvoyCompilationResult } from './types';
import { GlassCard } from './components/GlassCard';

interface PolicyGovernanceProps {
  colors: ThemeColors;
  policies: Policy[];
  selectedPolicy: Policy | null;
  onSelectPolicy: (p: Policy) => void;
  compiledXDS: EnvoyCompilationResult | null;
  policyVersions: PolicyVersion[];
  onDeployPolicy: (id: string) => void;
  onRollbackPolicy: (id: string, targetVer?: number) => void;
  onOpenEditModal: (p: Policy) => void;
  onOpenCreateModal: () => void;
  currentUserRole: string;
}

export const PolicyGovernanceView: React.FC<PolicyGovernanceProps> = ({
  colors,
  policies,
  selectedPolicy,
  onSelectPolicy,
  compiledXDS,
  policyVersions,
  onDeployPolicy,
  onRollbackPolicy,
  onOpenEditModal,
  onOpenCreateModal,
  currentUserRole,
}) => {
  const [diffFormat, setDiffFormat] = useState<'JSON' | 'YAML'>('JSON');
  const [copiedHash, setCopiedHash] = useState(false);

  const safePolicies = Array.isArray(policies) ? policies : [];
  const safeVersions = Array.isArray(policyVersions) ? policyVersions : [];

  const isApprover = currentUserRole === 'policy_approver' || currentUserRole === 'org_owner';
  const isSecurityAdmin = currentUserRole === 'security_admin' || currentUserRole === 'org_owner';

  const copyConfigHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  return (
    <div className="space-y-6">
      {/* 4-Eyes Governance Process Banner */}
      <GlassCard
        className="p-5 border"
        style={{
          backgroundColor: colors.cardBg,
          borderColor: colors.border,
          boxShadow: colors.shadow,
        }}
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-violet-500/15 text-violet-400">
              <GitPullRequest className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-heading font-bold text-sm" style={{ color: colors.mainText }}>
                Four-Eyes Separation-of-Duties Approval Gate
              </h3>
              <p className="text-xs text-slate-400 font-mono">
                Mandates that Security Admins draft policies, but only dedicated Policy Approvers can deploy to production Envoy proxies.
              </p>
            </div>
          </div>

          {/* Stepper Visualization */}
          <div className="flex items-center gap-2 text-xs font-mono">
            <div className="flex items-center gap-1.5 px-3 py-1 rounded-xl bg-amber-500/15 text-amber-300 border border-amber-500/30">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              1. Author Draft
            </div>
            <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
            <div className="flex items-center gap-1.5 px-3 py-1 rounded-xl bg-violet-500/15 text-violet-300 border border-violet-500/30">
              <span className="h-1.5 w-1.5 rounded-full bg-violet-400" />
              2. Four-Eyes Review
            </div>
            <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
            <div className="flex items-center gap-1.5 px-3 py-1 rounded-xl bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              3. Envoy Ingress
            </div>
          </div>
        </div>
      </GlassCard>

      {/* Main Governance Workspace (Split View) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column (5 Cols): Policy List & Version Timeline */}
        <div className="lg:col-span-5 space-y-6">
          <GlassCard
            className="p-5 border"
            style={{
              backgroundColor: colors.cardBg,
              borderColor: colors.border,
              boxShadow: colors.shadow,
            }}
          >
            <div className="flex items-center justify-between mb-4">
              <div>
                <h4 className="font-heading font-bold text-sm" style={{ color: colors.mainText }}>
                  Zero-Trust Policies
                </h4>
                <p className="text-[11px] text-slate-400 font-mono">
                  {safePolicies.length} active policy specifications
                </p>
              </div>

              {isSecurityAdmin && (
                <button
                  type="button"
                  onClick={onOpenCreateModal}
                  className="px-3 py-1.5 rounded-xl text-xs font-bold text-white flex items-center gap-1.5 bg-gradient-to-r from-violet-600 to-indigo-600 shadow-md shadow-violet-500/20 hover:brightness-110"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Author Draft</span>
                </button>
              )}
            </div>

            {/* Policy List */}
            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
              {safePolicies.map((p) => {
                const isSelected = selectedPolicy?.id === p.id;
                const isDraft = p.status === 'draft';
                const isDeployed = p.status === 'deployed';
                return (
                  <div
                    key={p.id}
                    onClick={() => onSelectPolicy(p)}
                    className="p-3.5 rounded-xl border transition-all cursor-pointer flex flex-col gap-2"
                    style={{
                      backgroundColor: isSelected ? colors.badgeBg : colors.mainBg,
                      borderColor: isSelected ? colors.primaryAccent : colors.border,
                    }}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-xs" style={{ color: colors.mainText }}>
                        {p.name}
                      </span>
                      <span
                        className={`text-[9px] font-mono px-2 py-0.5 rounded-full font-bold uppercase ${
                          isDeployed
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                            : isDraft
                            ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                            : 'bg-slate-500/15 text-slate-400'
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>

                    <p className="text-[11px] text-slate-400 line-clamp-2">
                      {p.description || 'No description provided.'}
                    </p>

                    <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 pt-1 border-t border-slate-700/15">
                      <span>Rev v{p.current_version || 1}</span>
                      <span>Rules: {p.rules ? p.rules.length : 1}</span>
                    </div>
                  </div>
                );
              })}

              {safePolicies.length === 0 && (
                <div className="py-12 text-center text-slate-500 text-xs font-mono">
                  No policies authored in this environment yet.
                </div>
              )}
            </div>
          </GlassCard>

          {/* Revision History & Targeted Rollback Drawer */}
          {selectedPolicy && (
            <GlassCard
              className="p-5 border"
              style={{
                backgroundColor: colors.cardBg,
                borderColor: colors.border,
                boxShadow: colors.shadow,
              }}
            >
              <div className="flex items-center gap-2 mb-3">
                <History className="w-4 h-4 text-violet-400" />
                <h4 className="font-heading font-bold text-xs uppercase tracking-wider" style={{ color: colors.mainText }}>
                  Version Audit Timeline: {selectedPolicy.name}
                </h4>
              </div>

              <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                {policyVersions.map((v) => (
                  <div
                    key={v.id || v.version}
                    className="p-2.5 rounded-xl border text-xs flex items-center justify-between"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}
                  >
                    <div>
                      <div className="font-bold flex items-center gap-1.5" style={{ color: colors.mainText }}>
                        <span>v{v.version}</span>
                        {v.version === selectedPolicy.current_version && (
                          <span className="text-[9px] px-1.5 py-0.2 rounded-full bg-emerald-500/15 text-emerald-400">
                            Current
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-400 font-mono">
                        {v.change_summary || 'Policy modification'}
                      </div>
                    </div>

                    {isApprover && v.version !== selectedPolicy.current_version && (
                      <button
                        type="button"
                        onClick={() => onRollbackPolicy(selectedPolicy.id, v.version)}
                        className="px-2.5 py-1 rounded-lg text-[10px] font-mono font-bold text-amber-300 bg-amber-500/15 border border-amber-500/30 flex items-center gap-1 hover:brightness-110"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Rollback
                      </button>
                    )}
                  </div>
                ))}
                {safeVersions.length === 0 && (
                  <div className="text-[11px] text-slate-500 font-mono py-2">
                    Single revision recorded.
                  </div>
                )}
              </div>
            </GlassCard>
          )}
        </div>

        {/* Right Column (7 Cols): Live Envoy xDS Filter Preview & Actions */}
        <div className="lg:col-span-7">
          {selectedPolicy ? (
            <GlassCard
              className="p-6 border flex flex-col justify-between h-full"
              style={{
                backgroundColor: colors.cardBg,
                borderColor: colors.border,
                boxShadow: colors.shadow,
              }}
            >
              <div>
                {/* Header & Diff Selector */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4 pb-4 border-b border-slate-700/20">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <Terminal className="w-4 h-4 text-cyan-400" />
                      <h3 className="font-heading font-extrabold text-base" style={{ color: colors.mainText }}>
                        {selectedPolicy.name}
                      </h3>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300 border border-violet-500/30">
                        v{selectedPolicy.current_version}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">
                      {selectedPolicy.description || 'Targeting SPIFFE workloads in this environment.'}
                    </p>
                  </div>

                  {/* Format Toggle */}
                  <div className="flex items-center p-1 rounded-xl border self-start" style={{ borderColor: colors.border, backgroundColor: colors.mainBg }}>
                    {(['JSON', 'YAML'] as const).map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => setDiffFormat(fmt)}
                        className="px-3 py-1 rounded-lg text-xs font-mono font-bold transition-all"
                        style={{
                          backgroundColor: diffFormat === fmt ? colors.primaryAccent : 'transparent',
                          color: diffFormat === fmt ? '#FFFFFF' : colors.secondaryText,
                        }}
                      >
                        {fmt}
                      </button>
                    ))}
                  </div>
                </div>

                {/* SHA-256 Hash Badge */}
                {compiledXDS?.config_hash && (
                  <div className="mb-4 p-2.5 rounded-xl border flex items-center justify-between text-xs font-mono" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
                    <div className="flex items-center gap-2 truncate">
                      <ShieldCheck className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                      <span className="text-slate-400">SHA-256:</span>
                      <span className="text-cyan-400 truncate">{compiledXDS.config_hash}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyConfigHash(compiledXDS.config_hash)}
                      className="p-1 rounded-md text-slate-400 hover:text-white"
                      title="Copy Hash"
                    >
                      {copiedHash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                )}

                {/* Syntax-Highlighted Code View */}
                <div className="rounded-xl overflow-hidden border border-slate-800 bg-[#06040C] p-4 text-xs font-mono text-slate-300 max-h-[380px] overflow-y-auto">
                  <pre className="leading-relaxed">
                    <code>
                      {compiledXDS?.envoy_rbac
                        ? JSON.stringify(compiledXDS.envoy_rbac, null, 2)
                        : JSON.stringify(selectedPolicy.rules || [], null, 2)}
                    </code>
                  </pre>
                </div>
              </div>

              {/* Action Bar */}
              <div className="pt-6 mt-6 border-t border-slate-700/20 flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs font-mono text-slate-400">
                  Status: <span className="font-bold uppercase text-violet-400">{selectedPolicy.status}</span>
                </div>

                <div className="flex items-center gap-2">
                  {isSecurityAdmin && (
                    <button
                      type="button"
                      onClick={() => onOpenEditModal(selectedPolicy)}
                      className="px-4 py-2 rounded-xl text-xs font-bold border flex items-center gap-1.5 transition-colors"
                      style={{
                        backgroundColor: colors.mainBg,
                        borderColor: colors.border,
                        color: colors.mainText,
                      }}
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>Edit Rules</span>
                    </button>
                  )}

                  {isApprover && selectedPolicy.status !== 'deployed' && (
                    <motion.button
                      whileHover={{ scale: 1.02 }}
                      whileTap={{ scale: 0.98 }}
                      type="button"
                      onClick={() => onDeployPolicy(selectedPolicy.id)}
                      className="px-5 py-2 rounded-xl text-xs font-bold text-white flex items-center gap-2 bg-gradient-to-r from-emerald-600 via-teal-600 to-cyan-600 shadow-lg shadow-emerald-500/25 hover:brightness-110"
                    >
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Approve & Deploy to Envoy</span>
                    </motion.button>
                  )}

                  {!isApprover && selectedPolicy.status === 'draft' && (
                    <div className="flex items-center gap-1.5 text-xs font-mono text-amber-400 bg-amber-500/10 px-3 py-1.5 rounded-xl border border-amber-500/20">
                      <Lock className="w-3.5 h-3.5" />
                      <span>Requires Policy Approver Sign-Off</span>
                    </div>
                  )}
                </div>
              </div>
            </GlassCard>
          ) : (
            <GlassCard
              className="p-12 border flex flex-col items-center justify-center text-center h-full text-slate-500 font-mono text-xs"
              style={{ backgroundColor: colors.cardBg, borderColor: colors.border }}
            >
              <GitPullRequest className="w-8 h-8 text-slate-600 mb-2" />
              Select a zero-trust policy to inspect its dynamic Envoy xDS compilation rules.
            </GlassCard>
          )}
        </div>
      </div>
    </div>
  );
};
