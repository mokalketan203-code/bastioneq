import React, { useEffect, useState, useCallback } from 'react';
import { Plus, AlertCircle, Loader2, CheckCircle, XCircle, Clock, Wifi } from 'lucide-react';
import { api } from '../api';
import { Workload } from '../types';

interface WorkloadsPageProps {
  envId: string;
  envName: string;
  trustDomain: string;
  role: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

const STATUS_ICON: Record<string, { icon: React.ElementType; cls: string; label: string }> = {
  active:              { icon: CheckCircle, cls: 'text-emerald-400', label: 'Active' },
  pending_attestation: { icon: Clock,       cls: 'text-amber-400',   label: 'Pending' },
  degraded:            { icon: AlertCircle, cls: 'text-orange-400',  label: 'Degraded' },
  offline:             { icon: XCircle,     cls: 'text-red-400',     label: 'Offline' },
};

function copyToClipboard(text: string, onToast: (m: string, t: 'success'|'error'|'info') => void) {
  navigator.clipboard.writeText(text)
    .then(() => onToast('Copied to clipboard.', 'info'))
    .catch(() => onToast('Failed to copy.', 'error'));
}

export default function WorkloadsPage({ envId, envName, trustDomain, role, onToast }: WorkloadsPageProps) {
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [loading, setLoading] = useState(true);
  const [showRegister, setShowRegister] = useState(false);
  const [regName, setRegName] = useState('');
  const [regSpiffe, setRegSpiffe] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const canWrite = ['org_admin', 'org_owner', 'platform_admin', 'security_admin'].includes(role);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const w = await api.listWorkloads(envId);
      setWorkloads(Array.isArray(w) ? w : []);
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [envId]);

  useEffect(() => { load(); }, [load]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const spiffe = regSpiffe.startsWith('spiffe://') ? regSpiffe : `spiffe://${trustDomain}/${regName.toLowerCase().replace(/\s+/g, '-')}`;
      await api.createWorkload({ environment_id: envId, name: regName, spiffe_id: spiffe });
      onToast('Workload registered.', 'success');
      setShowRegister(false);
      setRegName(''); setRegSpiffe('');
      load();
    } catch (err: any) {
      onToast(err.message, 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const summary = {
    total: workloads.length,
    active: workloads.filter(w => w.status === 'active').length,
    degraded: workloads.filter(w => ['degraded', 'offline'].includes(w.status)).length,
  };

  return (
    <div className="flex flex-col h-full">
      {/* Stats */}
      <div className="grid grid-cols-3 gap-4 p-6 pb-0">
        <div className="card p-4">
          <p className="text-xs text-slate-500 mb-1">Total Workloads</p>
          <p className="text-2xl font-bold font-mono text-slate-200">{summary.total}</p>
        </div>
        <div className="card p-4">
          <p className="text-xs text-slate-500 mb-1">Active</p>
          <p className="text-2xl font-bold font-mono text-emerald-400">{summary.active}</p>
        </div>
        <div className="card p-4">
          <p className="text-xs text-slate-500 mb-1">Issues</p>
          <p className="text-2xl font-bold font-mono text-orange-400">{summary.degraded}</p>
        </div>
      </div>

      {/* Toolbar */}
      <div className="flex items-center justify-between px-6 py-4">
        <p className="text-xs text-slate-500">{workloads.length} workloads · {envName}</p>
        {canWrite && (
          <button onClick={() => setShowRegister(true)} className="btn-primary">
            <Plus size={14} /> Register Workload
          </button>
        )}
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto px-6 pb-6">
        <div className="card overflow-hidden">
          {loading ? (
            <div className="flex items-center justify-center h-48 text-slate-500">
              <Loader2 size={20} className="animate-spin mr-2" /> Loading workloads…
            </div>
          ) : workloads.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-500">
              <Wifi size={32} className="mb-3 opacity-30" />
              <p className="text-sm">No workloads registered.</p>
            </div>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-700/60">
                  <th className="text-left px-5 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Name</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Status</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">SPIFFE ID</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {workloads.map(w => {
                  const st = STATUS_ICON[w.status] ?? { icon: AlertCircle, cls: 'text-slate-400', label: w.status };
                  const StIcon = st.icon;
                  return (
                    <tr key={w.id} className="table-row-hover border-b border-slate-700/20">
                      <td className="px-5 py-3 font-medium text-slate-200">{w.name}</td>
                      <td className="px-4 py-3">
                        <span className={`flex items-center gap-1.5 text-xs ${st.cls}`}>
                          <StIcon size={12} /> {st.label}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <button
                          onClick={() => copyToClipboard(w.spiffe_id, onToast)}
                          className="font-mono text-xs text-slate-400 hover:text-indigo-300 transition-colors text-left truncate max-w-xs block"
                          title={`${w.spiffe_id} — click to copy`}
                        >
                          {w.spiffe_id}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-500">
                        {w.last_heartbeat ? new Date(w.last_heartbeat).toLocaleString('en-GB', { hour12: false }) : '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Register Modal */}
      {showRegister && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-6">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setShowRegister(false)} />
          <div className="relative card shadow-2xl w-full max-w-md p-6">
            <h3 className="font-semibold text-white mb-5">Register Workload</h3>
            <form onSubmit={handleRegister} className="space-y-4">
              <div>
                <label className="label">Service Name *</label>
                <input className="input" value={regName} onChange={e => setRegName(e.target.value)} required placeholder="payment-service" />
              </div>
              <div>
                <label className="label">SPIFFE ID (auto-generated if blank)</label>
                <input className="input mono text-xs" value={regSpiffe} onChange={e => setRegSpiffe(e.target.value)}
                  placeholder={`spiffe://${trustDomain}/payment-service`} />
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowRegister(false)} className="btn-secondary">Cancel</button>
                <button type="submit" disabled={submitting} className="btn-primary">
                  {submitting ? <Loader2 size={14} className="animate-spin" /> : null}
                  Register
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
