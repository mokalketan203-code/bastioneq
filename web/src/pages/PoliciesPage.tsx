import React, { useEffect, useState, useCallback } from 'react';
import {
  Plus, Edit2, Trash2, CheckCircle,
  XCircle, Zap, AlertCircle, Loader2, ChevronLeft
} from 'lucide-react';
import { api } from '../api';
import { Policy, PolicyRule, Workload } from '../types';

interface PoliciesPageProps {
  envId: string;
  envName: string;
  trustDomain: string;
  role: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

const STATUS_BADGE: Record<string, { label: string; cls: string }> = {
  draft:        { label: 'Draft',       cls: 'badge-yellow' },
  validated:    { label: 'Approved',    cls: 'badge-blue' },
  deployed:     { label: 'Deployed',    cls: 'badge-green' },
  rolled_back:  { label: 'Rolled Back', cls: 'badge-gray' },
};

const ACTION_BADGE: Record<string, string> = {
  ALLOW: 'badge-green',
  DENY:  'badge-red',
};

const PROTO_COLORS: Record<string, string> = {
  http:  'badge-blue',
  grpc:  'badge-indigo',
  tcp:   'badge-gray',
};

const EMPTY_RULE: PolicyRule = {
  source_spiffe_id: '',
  destination_spiffe_id: '',
  protocol: 'http',
  action: 'ALLOW',
  methods: [],
  paths: [],
};

function normalizeSPIFFE(raw: string, trustDomain: string): string {
  if (!raw) return '';
  if (raw.startsWith('spiffe://')) return raw;
  if (raw.startsWith('/')) return `spiffe://${trustDomain}${raw}`;
  return `spiffe://${trustDomain}/${raw}`;
}

export default function PoliciesPage({ envId, envName, trustDomain, role, onToast }: PoliciesPageProps) {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Policy | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [editTarget, setEditTarget] = useState<Policy | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [deploying, setDeploying] = useState<string | null>(null);

  // Form state
  const [formName, setFormName] = useState('');
  const [formDesc, setFormDesc] = useState('');
  const [formRules, setFormRules] = useState<PolicyRule[]>([{ ...EMPTY_RULE }]);
  const [formChangeSummary, setFormChangeSummary] = useState('');

  const canWrite = ['security_admin', 'org_admin', 'org_owner', 'platform_admin'].includes(role);
  const canApprove = ['policy_approver', 'org_owner', 'org_admin', 'platform_admin'].includes(role);
  const canDeploy = ['policy_approver', 'org_owner', 'platform_admin'].includes(role);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [p, w] = await Promise.all([
        api.listPolicies(envId),
        api.listWorkloads(envId),
      ]);
      setPolicies(Array.isArray(p) ? p : []);
      setWorkloads(Array.isArray(w) ? w : []);
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [envId]);

  useEffect(() => { load(); }, [load]);

  const openCreate = () => {
    setEditTarget(null);
    setFormName('');
    setFormDesc('');
    setFormChangeSummary('');
    setFormRules([{
      ...EMPTY_RULE,
      source_spiffe_id: `spiffe://${trustDomain}/`,
      destination_spiffe_id: `spiffe://${trustDomain}/`,
    }]);
    setShowModal(true);
  };

  const openEdit = (p: Policy) => {
    setEditTarget(p);
    setFormName(p.name);
    setFormDesc(p.description || '');
    setFormChangeSummary('');
    setFormRules(p.rules.map(r => ({ ...r })));
    setShowModal(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const normalizedRules = formRules.map(r => ({
        ...r,
        source_spiffe_id: normalizeSPIFFE(r.source_spiffe_id, trustDomain),
        destination_spiffe_id: normalizeSPIFFE(r.destination_spiffe_id, trustDomain),
        methods: r.methods?.filter(Boolean) || [],
        paths: r.paths?.filter(Boolean) || [],
      }));

      if (editTarget) {
        await api.updatePolicy(editTarget.id, {
          name: formName,
          description: formDesc,
          rules: normalizedRules,
          change_summary: formChangeSummary,
        });
        onToast('Policy updated.', 'success');
      } else {
        await api.createPolicy({
          environment_id: envId,
          name: formName,
          description: formDesc,
          rules: normalizedRules,
        });
        onToast('Policy created.', 'success');
      }
      setShowModal(false);
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeploy = async (p: Policy) => {
    setDeploying(p.id);
    try {
      await api.deployPolicy(p.id);
      onToast(`"${p.name}" deployed to Envoy.`, 'success');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    } finally {
      setDeploying(null);
    }
  };

  const handleCompile = async (p: Policy) => {
    try {
      await api.compilePolicy(p.id);
      onToast(`"${p.name}" compiled & approved.`, 'success');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    }
  };

  const updateRule = (idx: number, field: keyof PolicyRule, value: any) => {
    setFormRules(rules => rules.map((r, i) => i === idx ? { ...r, [field]: value } : r));
  };

  const addRule = () => setFormRules(r => [...r, {
    ...EMPTY_RULE,
    source_spiffe_id: `spiffe://${trustDomain}/`,
    destination_spiffe_id: `spiffe://${trustDomain}/`,
  }]);

  const removeRule = (idx: number) => setFormRules(r => r.filter((_, i) => i !== idx));

  return (
    <div className="flex flex-col md:flex-row gap-0 h-full">
      {/* Policy list */}
      <div className={`flex flex-col ${selected ? 'hidden md:flex md:w-1/2 md:border-r border-slate-700/60' : 'w-full'} h-full min-w-0`}>
        {/* Toolbar */}
        <div className="flex items-center justify-between px-4 md:px-6 py-3 md:py-4 border-b border-slate-700/60">
          <div>
            <h2 className="text-base font-semibold text-white">Policies</h2>
            <p className="text-xs text-slate-500 mt-0.5">{policies.length} total · {envName}</p>
          </div>
          {canWrite && (
            <button onClick={openCreate} className="btn-primary text-xs md:text-sm">
              <Plus size={14} /> New Policy
            </button>
          )}
        </div>

        {/* Table */}
        <div className="flex-1 overflow-auto">
          {loading ? (
            <div className="flex items-center justify-center h-48 text-slate-500">
              <Loader2 size={20} className="animate-spin mr-2" /> Loading policies…
            </div>
          ) : policies.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-500">
              <AlertCircle size={32} className="mb-3 opacity-30" />
              <p className="text-sm">No policies yet.</p>
              {canWrite && (
                <button onClick={openCreate} className="mt-3 btn-secondary text-xs">
                  <Plus size={12} /> Create first policy
                </button>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm min-w-[500px]">
                <thead>
                  <tr className="border-b border-slate-700/60">
                    <th className="text-left px-4 md:px-6 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Name</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Status</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Rules</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Version</th>
                    <th className="px-4 py-3" />
                  </tr>
                </thead>
                <tbody>
                  {policies.map(p => {
                    const badge = STATUS_BADGE[p.status] ?? { label: p.status, cls: 'badge-gray' };
                    const isSelected = selected?.id === p.id;
                    return (
                      <tr
                        key={p.id}
                        onClick={() => setSelected(isSelected ? null : p)}
                        className={`table-row-hover cursor-pointer border-b border-slate-700/30 ${isSelected ? 'bg-indigo-600/10' : ''}`}
                      >
                        <td className="px-4 md:px-6 py-3">
                          <div className="font-medium text-slate-200">{p.name}</div>
                          {p.description && <div className="text-xs text-slate-500 truncate max-w-xs">{p.description}</div>}
                        </td>
                        <td className="px-4 py-3">
                          <span className={badge.cls}>{badge.label}</span>
                        </td>
                        <td className="px-4 py-3 text-slate-400">{p.rules?.length ?? 0}</td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-500">v{p.current_version}</td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-1 justify-end">
                            {canWrite && (
                              <button onClick={e => { e.stopPropagation(); openEdit(p); }} className="btn-ghost p-1.5" title="Edit">
                                <Edit2 size={13} />
                              </button>
                            )}
                            {canApprove && p.status === 'draft' && (
                              <button onClick={e => { e.stopPropagation(); handleCompile(p); }} className="btn-ghost p-1.5 text-blue-400" title="Approve">
                                <CheckCircle size={13} />
                              </button>
                            )}
                            {canDeploy && p.status === 'validated' && (
                              <button
                                onClick={e => { e.stopPropagation(); handleDeploy(p); }}
                                disabled={deploying === p.id}
                                className="btn-ghost p-1.5 text-emerald-400"
                                title="Deploy to Envoy"
                              >
                                {deploying === p.id ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Detail panel */}
      {selected && (
        <div className="w-full md:w-1/2 flex flex-col h-full overflow-auto bg-[#0F1117] min-w-0">
          <div className="flex items-center justify-between px-4 md:px-6 py-3 md:py-4 border-b border-slate-700/60">
            <div>
              <button
                onClick={() => setSelected(null)}
                className="md:hidden flex items-center gap-1 text-xs text-indigo-400 hover:text-indigo-300 font-medium mb-1"
              >
                <ChevronLeft size={14} /> Back to policies
              </button>
              <h3 className="text-sm font-semibold text-white">{selected.name}</h3>
              <p className="text-xs text-slate-500 font-mono mt-0.5">v{selected.current_version} · {selected.id.slice(0, 8)}…</p>
            </div>
            <button onClick={() => setSelected(null)} className="btn-ghost p-1.5" aria-label="Close detail"><XCircle size={15} /></button>
          </div>

          <div className="p-4 md:p-6 space-y-6">
            {/* Rules */}
            <div>
              <p className="text-xs font-semibold text-slate-500 uppercase tracking-wide mb-3">Rules</p>
              <div className="space-y-2">
                {(selected.rules || []).map((rule, i) => (
                  <div key={i} className="card p-3 text-xs space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className={ACTION_BADGE[rule.action] || 'badge-gray'}>{rule.action}</span>
                      <span className={PROTO_COLORS[rule.protocol] || 'badge-gray'}>{rule.protocol.toUpperCase()}</span>
                    </div>
                    <div className="text-slate-500">
                      <span className="text-slate-400">From:</span>{' '}
                      <span className="mono text-slate-300 break-all">{rule.source_spiffe_id}</span>
                    </div>
                    <div className="text-slate-500">
                      <span className="text-slate-400">To:</span>{' '}
                      <span className="mono text-slate-300 break-all">{rule.destination_spiffe_id}</span>
                    </div>
                    {rule.paths && rule.paths.length > 0 && (
                      <div className="text-slate-500">
                        <span className="text-slate-400">Paths:</span>{' '}
                        <span className="mono">{rule.paths.join(', ')}</span>
                      </div>
                    )}
                    {rule.methods && rule.methods.length > 0 && (
                      <div className="text-slate-500">
                        <span className="text-slate-400">Methods:</span>{' '}
                        <span className="mono">{rule.methods.join(', ')}</span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Actions */}
            <div className="flex flex-wrap gap-2">
              {canWrite && (
                <button onClick={() => openEdit(selected)} className="btn-secondary text-xs">
                  <Edit2 size={12} /> Edit Policy
                </button>
              )}
              {canApprove && selected.status === 'draft' && (
                <button onClick={() => handleCompile(selected)} className="btn-secondary text-xs text-blue-400">
                  <CheckCircle size={12} /> Approve
                </button>
              )}
              {canDeploy && selected.status === 'validated' && (
                <button onClick={() => handleDeploy(selected)} disabled={deploying === selected.id} className="btn-primary text-xs">
                  {deploying === selected.id ? <Loader2 size={12} className="animate-spin" /> : <Zap size={12} />}
                  Deploy to Envoy
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Modal */}
      {showModal && (
        <div className="fixed inset-0 z-50 flex items-start justify-center p-3 sm:p-6 pt-6 sm:pt-16">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setShowModal(false)} />
          <div className="relative card shadow-2xl w-full max-w-2xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-4 sm:px-6 py-3 sm:py-4 border-b border-slate-700">
              <h3 className="font-semibold text-white text-sm sm:text-base">{editTarget ? 'Edit Policy' : 'New Policy'}</h3>
              <button onClick={() => setShowModal(false)} className="btn-ghost p-1" aria-label="Close modal"><XCircle size={16} /></button>
            </div>

            <form onSubmit={handleSubmit} className="flex-1 overflow-auto p-4 sm:p-6 space-y-4 sm:space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 sm:gap-4">
                <div className="sm:col-span-2">
                  <label className="label">Policy Name *</label>
                  <input className="input" value={formName} onChange={e => setFormName(e.target.value)} required placeholder="e.g., API Gateway Access" />
                </div>
                <div className="sm:col-span-2">
                  <label className="label">Description</label>
                  <input className="input" value={formDesc} onChange={e => setFormDesc(e.target.value)} placeholder="Optional description" />
                </div>
              </div>

              {/* Quick pick workloads */}
              {workloads.length > 0 && (
                <div>
                  <label className="label">Workload Quick-Pick</label>
                  <div className="flex flex-wrap gap-1.5">
                    {workloads.map(w => (
                      <button
                        key={w.id}
                        type="button"
                        onClick={() => {
                          const spiffe = w.spiffe_id || normalizeSPIFFE(w.name, trustDomain);
                          setFormRules(rules => {
                            const updated = [...rules];
                            if (updated.length > 0 && !updated[0].source_spiffe_id.endsWith('/')) {
                              updated[0] = { ...updated[0], source_spiffe_id: spiffe };
                            }
                            return updated;
                          });
                        }}
                        className="text-xs px-2 py-1 rounded bg-slate-700 text-slate-300 hover:bg-indigo-600/30 hover:text-indigo-300 transition-colors mono"
                      >
                        {w.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Rules */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="label mb-0">Rules *</label>
                  <button type="button" onClick={addRule} className="btn-ghost text-xs p-1">
                    <Plus size={12} /> Add Rule
                  </button>
                </div>
                <div className="space-y-3">
                  {formRules.map((rule, idx) => (
                    <div key={idx} className="card p-4 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-slate-400">Rule {idx + 1}</span>
                        {formRules.length > 1 && (
                          <button type="button" onClick={() => removeRule(idx)} className="text-red-400 hover:text-red-300">
                            <Trash2 size={12} />
                          </button>
                        )}
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="label">Source SPIFFE ID</label>
                          <input className="input mono text-xs" value={rule.source_spiffe_id}
                            onChange={e => updateRule(idx, 'source_spiffe_id', e.target.value)}
                            placeholder={`spiffe://${trustDomain}/service-name`} />
                        </div>
                        <div>
                          <label className="label">Destination SPIFFE ID</label>
                          <input className="input mono text-xs" value={rule.destination_spiffe_id}
                            onChange={e => updateRule(idx, 'destination_spiffe_id', e.target.value)}
                            placeholder={`spiffe://${trustDomain}/service-name`} />
                        </div>
                        <div>
                          <label className="label">Protocol</label>
                          <select className="select" value={rule.protocol}
                            onChange={e => updateRule(idx, 'protocol', e.target.value as 'http' | 'grpc' | 'tcp')}>
                            <option value="http">HTTP</option>
                            <option value="grpc">gRPC</option>
                            <option value="tcp">TCP</option>
                          </select>
                        </div>
                        <div>
                          <label className="label">Action</label>
                          <select className="select" value={rule.action}
                            onChange={e => updateRule(idx, 'action', e.target.value as 'ALLOW' | 'DENY')}>
                            <option value="ALLOW">ALLOW</option>
                            <option value="DENY">DENY</option>
                          </select>
                        </div>
                        {rule.protocol === 'http' && (
                          <>
                            <div>
                              <label className="label">Paths (comma-separated)</label>
                              <input className="input mono text-xs"
                                value={(rule.paths || []).join(', ')}
                                onChange={e => updateRule(idx, 'paths', e.target.value.split(',').map(s => s.trim()).filter(Boolean))}
                                placeholder="/api/v1/*, /health" />
                            </div>
                            <div>
                              <label className="label">Methods (comma-separated)</label>
                              <input className="input mono text-xs"
                                value={(rule.methods || []).join(', ')}
                                onChange={e => updateRule(idx, 'methods', e.target.value.split(',').map(s => s.trim().toUpperCase()).filter(Boolean))}
                                placeholder="GET, POST" />
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {editTarget && (
                <div>
                  <label className="label">Change Summary</label>
                  <input className="input" value={formChangeSummary} onChange={e => setFormChangeSummary(e.target.value)} placeholder="What changed?" />
                </div>
              )}

              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowModal(false)} className="btn-secondary">Cancel</button>
                <button type="submit" disabled={submitting} className="btn-primary">
                  {submitting ? <Loader2 size={14} className="animate-spin" /> : null}
                  {editTarget ? 'Save Changes' : 'Create Policy'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
