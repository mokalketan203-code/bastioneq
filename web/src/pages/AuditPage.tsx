import { useEffect, useState, useCallback } from 'react';
import { Download, ShieldCheck, AlertTriangle, Loader2, AlertCircle, CheckCircle, XCircle } from 'lucide-react';
import { api } from '../api';
import { AuditEvent } from '../types';

interface AuditPageProps {
  role: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

function fmt(ts: string) {
  return new Date(ts).toLocaleString('en-GB', { hour12: false, day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default function AuditPage({ role, onToast }: AuditPageProps) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ status: string; total: number; verified: number; tampered: number } | null>(null);
  const [filterAction, setFilterAction] = useState('');

  const canExport = ['auditor', 'org_owner', 'platform_admin'].includes(role);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const evts = await api.listAuditEvents({
        limit: 500,
        ...(filterAction ? { action: filterAction } : {}),
      });
      setEvents(Array.isArray(evts) ? evts : []);
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [filterAction]);

  useEffect(() => { load(); }, [load]);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const r = await api.verifyAuditIntegrity();
      setVerifyResult({
        status: r.integrity_status,
        total: r.total_events,
        verified: r.verified_events,
        tampered: r.tampered_events,
      });
      onToast(`Integrity: ${r.integrity_status}`, r.all_hashes_valid ? 'success' : 'error');
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setVerifying(false);
    }
  };

  const handleExportCSV = async () => {
    try {
      const csvData = await api.exportAuditEventsCSV(1000);
      const blob = new Blob([csvData], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-export-${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('Exported CSV.', 'success');
    } catch (e: any) {
      onToast(e.message, 'error');
    }
  };

  const handleExportJSON = async () => {
    try {
      const report = await api.exportAuditEventsJSON(1000);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-export-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('Exported JSON.', 'success');
    } catch (e: any) {
      onToast(e.message, 'error');
    }
  };

  // Collect distinct action types for filter
  const actionTypes = Array.from(new Set(events.map(e => e.action))).sort();

  return (
    <div className="flex flex-col h-full min-w-0">
      {/* Verify banner */}
      {verifyResult && (
        <div className={`mx-4 md:mx-6 mt-4 md:mt-6 flex items-center gap-3 p-3 rounded-lg border text-sm ${
          verifyResult.tampered > 0
            ? 'bg-red-500/10 border-red-500/30 text-red-400'
            : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {verifyResult.tampered > 0
            ? <AlertTriangle size={16} />
            : <CheckCircle size={16} />}
          <span className="font-medium">{verifyResult.status}</span>
          <span className="text-xs opacity-70">
            {verifyResult.verified}/{verifyResult.total} verified · {verifyResult.tampered} tampered
          </span>
          <button onClick={() => setVerifyResult(null)} className="ml-auto opacity-60 hover:opacity-100" aria-label="Close verify alert">
            <XCircle size={14} />
          </button>
        </div>
      )}

      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 md:gap-3 px-4 md:px-6 py-3 md:py-4">
        <select className="select w-40 sm:w-48 text-xs py-1.5" value={filterAction} onChange={e => setFilterAction(e.target.value)}>
          <option value="">All Actions</option>
          {actionTypes.map(a => <option key={a} value={a}>{a}</option>)}
        </select>
        <span className="text-xs text-slate-500 flex-1 whitespace-nowrap">{events.length} records</span>

        <button onClick={handleVerify} disabled={verifying} className="btn-secondary text-xs">
          {verifying ? <Loader2 size={12} className="animate-spin" /> : <ShieldCheck size={12} />}
          <span className="hidden sm:inline">Verify Integrity</span>
          <span className="sm:hidden">Verify</span>
        </button>

        {canExport && (
          <div className="flex items-center gap-1.5">
            <button onClick={handleExportCSV} className="btn-secondary text-xs py-1.5">
              <Download size={12} /> CSV
            </button>
            <button onClick={handleExportJSON} className="btn-secondary text-xs py-1.5">
              <Download size={12} /> JSON
            </button>
          </div>
        )}
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto px-4 md:px-6 pb-4 md:pb-6">
        <div className="card overflow-hidden">
          {loading ? (
            <div className="flex items-center justify-center h-48 text-slate-500">
              <Loader2 size={20} className="animate-spin mr-2" /> Loading audit log…
            </div>
          ) : events.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-500">
              <AlertCircle size={32} className="mb-3 opacity-30" />
              <p className="text-sm">No audit events yet.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs min-w-[700px]">
                <thead>
                  <tr className="border-b border-slate-700/60">
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide whitespace-nowrap">Time</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Actor</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Role</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Action</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Resource</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Hash</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Verified</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map(evt => (
                    <tr key={evt.id} className="table-row-hover border-b border-slate-700/20">
                    <td className="px-4 py-2.5 font-mono text-slate-500 whitespace-nowrap">{fmt(evt.timestamp)}</td>
                    <td className="px-4 py-2.5 text-slate-400 font-mono truncate max-w-[100px]" title={evt.actor_id}>
                      {evt.actor_id.slice(0, 8)}…
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">{evt.actor_role}</td>
                    <td className="px-4 py-2.5">
                      <span className="font-mono text-indigo-300 bg-indigo-500/10 px-1.5 py-0.5 rounded">{evt.action}</span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      <span className="text-slate-500">{evt.resource_type}</span>{' '}
                      <span className="font-mono">{evt.resource_id.slice(0, 8)}…</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600 max-w-[100px] truncate" title={evt.payload_hash}>
                      {evt.payload_hash.slice(0, 12)}…
                    </td>
                    <td className="px-4 py-2.5">
                      {evt.hash_verified === true ? (
                        <CheckCircle size={12} className="text-emerald-400" />
                      ) : evt.hash_verified === false ? (
                        <XCircle size={12} className="text-red-400" />
                      ) : (
                        <span className="text-slate-700">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          )}
        </div>
      </div>
    </div>
  );
}
