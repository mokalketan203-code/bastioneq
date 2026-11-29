import React, { useEffect, useState, useCallback } from 'react';
import { AlertTriangle, Shield, Ban, Clock, Filter, Loader2, AlertCircle } from 'lucide-react';
import { api } from '../api';
import { SecurityEvent, SecurityStats } from '../types';

interface TelemetryPageProps {
  envId: string;
  envName?: string;
  role?: string;
  onToast: (msg: string, type: 'success' | 'error' | 'info') => void;
}

const DECISION_BADGE: Record<string, { label: string; cls: string; icon: React.ElementType }> = {
  PERMITTED:            { label: 'Permitted',      cls: 'badge-green',  icon: Shield },
  DENIED_UNAUTHORIZED:  { label: 'Denied',         cls: 'badge-red',    icon: Ban },
  DENIED_EXPIRED_CERT:  { label: 'Cert Expired',   cls: 'badge-yellow', icon: AlertTriangle },
  RATE_LIMITED:         { label: 'Rate Limited',   cls: 'badge-yellow', icon: Clock },
};

const SEVERITY_BADGE: Record<string, string> = {
  INFO:     'badge-blue',
  WARNING:  'badge-yellow',
  CRITICAL: 'badge-red',
};

function fmt(ts: string) {
  return new Date(ts).toLocaleString('en-GB', { hour12: false, day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default function TelemetryPage({ envId, onToast }: TelemetryPageProps) {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [stats, setStats] = useState<SecurityStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [filterDecision, setFilterDecision] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [evts, st] = await Promise.all([
        api.listSecurityEvents({ environment_id: envId, limit: 200,
          ...(filterDecision ? { decision: filterDecision } : {}),
          ...(filterSeverity ? { severity: filterSeverity } : {}),
        }),
        api.getSecurityStats(envId),
      ]);
      setEvents(Array.isArray(evts) ? evts : []);
      setStats(st);
    } catch (e: any) {
      onToast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [envId, filterDecision, filterSeverity]);

  useEffect(() => { load(); }, [load]);

  const statCards = stats ? [
    { label: 'Total Events',    value: stats.total_events,    color: 'text-slate-200' },
    { label: 'Permitted',       value: stats.permitted_count,  color: 'text-emerald-400' },
    { label: 'Denied',          value: stats.denied_count,     color: 'text-red-400' },
    { label: 'Critical Alerts', value: stats.critical_alerts,  color: 'text-orange-400' },
  ] : [];

  return (
    <div className="flex flex-col h-full min-w-0">
      {/* Stats row */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 p-4 md:p-6 pb-0">
          {statCards.map(s => (
            <div key={s.label} className="card p-3 md:p-4">
              <p className="text-[11px] md:text-xs text-slate-500 mb-1">{s.label}</p>
              <p className={`text-xl md:text-2xl font-bold font-mono ${s.color}`}>{s.value.toLocaleString()}</p>
            </div>
          ))}
        </div>
      )}

      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 md:gap-3 px-4 md:px-6 py-3 md:py-4">
        <div className="flex items-center gap-1.5 text-slate-500 text-xs">
          <Filter size={14} />
          <span className="hidden sm:inline">Filters:</span>
        </div>
        <select
          className="select w-36 sm:w-44 text-xs py-1.5"
          value={filterDecision}
          onChange={e => setFilterDecision(e.target.value)}
        >
          <option value="">All Decisions</option>
          <option value="PERMITTED">Permitted</option>
          <option value="DENIED_UNAUTHORIZED">Denied</option>
          <option value="DENIED_EXPIRED_CERT">Cert Expired</option>
          <option value="RATE_LIMITED">Rate Limited</option>
        </select>
        <select
          className="select w-32 sm:w-36 text-xs py-1.5"
          value={filterSeverity}
          onChange={e => setFilterSeverity(e.target.value)}
        >
          <option value="">All Severities</option>
          <option value="INFO">Info</option>
          <option value="WARNING">Warning</option>
          <option value="CRITICAL">Critical</option>
        </select>
        <span className="text-xs text-slate-600 ml-auto whitespace-nowrap">{events.length} events</span>
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto px-4 md:px-6 pb-4 md:pb-6">
        <div className="card overflow-hidden">
          {loading ? (
            <div className="flex items-center justify-center h-48 text-slate-500">
              <Loader2 size={20} className="animate-spin mr-2" /> Loading events…
            </div>
          ) : events.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-500">
              <AlertCircle size={32} className="mb-3 opacity-30" />
              <p className="text-sm">No security events yet.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs min-w-[700px]">
                <thead>
                  <tr className="border-b border-slate-700/60">
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide whitespace-nowrap">Time</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Decision</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Severity</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Protocol</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Source</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Destination</th>
                    <th className="text-left px-4 py-3 text-slate-500 font-medium uppercase tracking-wide">Path</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map(evt => {
                    const decision = DECISION_BADGE[evt.decision] ?? { label: evt.decision, cls: 'badge-gray', icon: AlertCircle };
                    const DecIcon = decision.icon;
                    return (
                      <tr key={evt.id} className="table-row-hover border-b border-slate-700/20">
                        <td className="px-4 py-2.5 font-mono text-slate-500 whitespace-nowrap">{fmt(evt.timestamp)}</td>
                        <td className="px-4 py-2.5">
                          <span className={decision.cls}>
                            <DecIcon size={10} /> {decision.label}
                          </span>
                        </td>
                        <td className="px-4 py-2.5">
                          <span className={SEVERITY_BADGE[evt.severity] || 'badge-gray'}>{evt.severity}</span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-400">{evt.protocol}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-400 max-w-[180px] truncate" title={evt.source_identity}>{evt.source_identity}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-400 max-w-[180px] truncate" title={evt.destination_identity}>{evt.destination_identity}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-500">{evt.path || '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
