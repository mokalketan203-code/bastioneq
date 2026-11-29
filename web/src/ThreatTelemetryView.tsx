import React from 'react';
import { motion } from 'framer-motion';
import { 
  Activity, Radio, ShieldAlert, AlertTriangle, ShieldCheck, 
  Send, Lock, Play, Filter, Database
} from 'lucide-react';
import { ThemeColors } from './theme';
import { SecurityEvent, SecurityStats } from './types';
import { GlassCard } from './components/GlassCard';

interface ThreatTelemetryProps {
  colors: ThemeColors;
  events: SecurityEvent[];
  stats: SecurityStats | null;
  siemUrl: string;
  setSiemUrl: (url: string) => void;
  siemStatus: { state: string; message: string };
  onTestSiemPing: () => void;
  onSimulateEvent: () => void;
  severityFilter: string;
  setSeverityFilter: (s: string) => void;
  decisionFilter: string;
  setDecisionFilter: (d: string) => void;
  envFilter: string;
  setEnvFilter: (e: string) => void;
  isAuditor: boolean;
}

export const ThreatTelemetryView: React.FC<ThreatTelemetryProps> = ({
  colors,
  events,
  stats,
  siemUrl,
  setSiemUrl,
  siemStatus,
  onTestSiemPing,
  onSimulateEvent,
  severityFilter,
  setSeverityFilter,
  decisionFilter,
  setDecisionFilter,
  envFilter,
  setEnvFilter,
  isAuditor,
}) => {
  const safeEvents = Array.isArray(events) ? events : [];

  const filteredEvents = safeEvents.filter((ev) => {
    if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
    if (decisionFilter === 'DENY' && ev.decision === 'PERMITTED') return false;
    if (decisionFilter === 'ALLOW' && ev.decision !== 'PERMITTED') return false;
    if (envFilter !== 'ALL' && ev.environment_id !== envFilter) return false;
    return true;
  });

  const total = stats?.total_events ?? safeEvents.length;
  const permitted = stats?.permitted_count ?? safeEvents.filter((e) => e.decision === 'PERMITTED').length;
  const denied = stats?.denied_count ?? safeEvents.filter((e) => e.decision !== 'PERMITTED').length;
  const critical = stats?.critical_alerts ?? safeEvents.filter((e) => e.severity === 'CRITICAL').length;
  const warnings = stats?.warning_alerts ?? safeEvents.filter((e) => e.severity === 'WARNING').length;

  return (
    <div className="space-y-6">
      {/* 4 KPI Metric Cards with 3D Hover Tilt */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Events */}
        <GlassCard
          glowColor="rgba(139, 92, 246, 0.25)"
          className="p-5 border"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider" style={{ color: colors.secondaryText }}>
              Total Handshakes
            </span>
            <div className="p-2 rounded-xl bg-violet-500/15 text-violet-400">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-heading font-extrabold" style={{ color: colors.mainText }}>
            {total.toLocaleString()}
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[11px] font-mono text-emerald-400">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            100% SPIFFE mTLS Verified
          </div>
        </GlassCard>

        {/* Permitted Ingress */}
        <GlassCard
          glowColor="rgba(16, 185, 129, 0.25)"
          className="p-5 border"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider" style={{ color: colors.secondaryText }}>
              Authorized Ingress
            </span>
            <div className="p-2 rounded-xl bg-emerald-500/15 text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-heading font-extrabold text-emerald-400">
            {permitted.toLocaleString()}
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[11px] font-mono" style={{ color: colors.secondaryText }}>
            Ratio: {total > 0 ? ((permitted / total) * 100).toFixed(1) : '100'}% Permitted
          </div>
        </GlassCard>

        {/* Denied Unauthorized */}
        <GlassCard
          glowColor="rgba(244, 63, 94, 0.25)"
          className="p-5 border"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider" style={{ color: colors.secondaryText }}>
              Denied Handshakes
            </span>
            <div className="p-2 rounded-xl bg-rose-500/15 text-rose-400">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-heading font-extrabold text-rose-400">
            {denied.toLocaleString()}
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[11px] font-mono text-rose-400">
            Zero-Trust RBAC Enforced
          </div>
        </GlassCard>

        {/* Critical Alerts */}
        <GlassCard
          glowColor="rgba(245, 158, 11, 0.25)"
          className="p-5 border"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider" style={{ color: colors.secondaryText }}>
              Critical Alerts
            </span>
            <div className="p-2 rounded-xl bg-amber-500/15 text-amber-400">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-heading font-extrabold text-amber-400">
            {critical.toLocaleString()}
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[11px] font-mono text-amber-400">
            {warnings} Warnings Flagged
          </div>
        </GlassCard>
      </div>

      {/* Interactive Threat Radar & SIEM Webhook Integration */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Animated Threat Radar */}
        <GlassCard
          className="p-6 border flex flex-col items-center justify-center text-center relative overflow-hidden"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div className="w-full flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-violet-400 animate-pulse" />
              <span className="text-xs font-mono font-bold uppercase tracking-wider" style={{ color: colors.mainText }}>
                SPIFFE Threat Radar
              </span>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300 border border-violet-500/25">
              LIVE SWEEP
            </span>
          </div>

          {/* Concentric Radar Rings with Sweep Line */}
          <div className="relative w-52 h-52 my-3 flex items-center justify-center">
            {/* Outer Ring */}
            <div className="absolute inset-0 rounded-full border border-violet-500/25" />
            {/* Middle Ring */}
            <div className="absolute inset-8 rounded-full border border-violet-500/20" />
            {/* Inner Ring */}
            <div className="absolute inset-16 rounded-full border border-violet-500/30" />
            {/* Center Core */}
            <div className="h-3 w-3 rounded-full bg-violet-400 shadow-[0_0_12px_rgba(139,92,246,1)] z-10" />

            {/* Crosshairs */}
            <div className="absolute inset-x-0 h-px bg-violet-500/20" />
            <div className="absolute inset-y-0 w-px bg-violet-500/20" />

            {/* Radar Sweep Ray */}
            <div className="absolute inset-0 animate-radar-sweep pointer-events-none">
              <div className="h-1/2 w-1/2 border-r border-violet-400/80 bg-gradient-to-br from-violet-500/30 to-transparent origin-bottom-right" />
            </div>

            {/* Detected Attack Blips */}
            {denied > 0 && (
              <motion.div
                animate={{ scale: [1, 1.4, 1], opacity: [0.7, 1, 0.7] }}
                transition={{ duration: 1.8, repeat: Infinity }}
                className="absolute top-10 right-12 h-2.5 w-2.5 rounded-full bg-rose-500 shadow-[0_0_10px_rgba(244,63,94,1)]"
                title="Unauthorized Handshake Detected"
              />
            )}
            <motion.div
              animate={{ opacity: [0.5, 1, 0.5] }}
              transition={{ duration: 2.2, repeat: Infinity }}
              className="absolute bottom-12 left-14 h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,1)]"
              title="Verified Workload"
            />
          </div>

          <div className="text-xs font-mono text-slate-400 mt-2">
            Monitoring SPIFFE identities across trust domains
          </div>
        </GlassCard>

        {/* SIEM Forwarder & Simulation Controls */}
        <GlassCard
          className="lg:col-span-2 p-6 border flex flex-col justify-between"
          style={{
            backgroundColor: colors.cardBg,
            borderColor: colors.border,
            boxShadow: colors.shadow,
          }}
        >
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-cyan-500/15 text-cyan-400">
                  <Database className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="font-heading font-bold text-sm" style={{ color: colors.mainText }}>
                    Enterprise SIEM Forwarding Pipeline
                  </h3>
                  <p className="text-xs text-slate-400 font-mono">
                    Streams real-time mTLS handshakes & audit payloads via mTLS HEC
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-emerald-400 beacon-pulse" />
                <span className="text-xs font-mono text-emerald-400 font-semibold uppercase">
                  {siemStatus.state}
                </span>
              </div>
            </div>

            {/* SIEM Webhook URL Input */}
            <div className="space-y-3 mb-4">
              <label className="block text-xs font-mono text-slate-400">
                HTTPS Event Collector Endpoint (TLS 1.3 Strict)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={siemUrl}
                  onChange={(e) => setSiemUrl(e.target.value)}
                  className="flex-1 px-3.5 py-2.5 rounded-xl border text-xs font-mono"
                  style={{
                    backgroundColor: colors.mainBg,
                    borderColor: colors.border,
                    color: colors.mainText,
                  }}
                />
                <button
                  type="button"
                  onClick={onTestSiemPing}
                  className="px-4 py-2 rounded-xl text-xs font-bold text-white flex items-center gap-1.5 shadow-lg shadow-violet-500/20 bg-gradient-to-r from-violet-600 to-indigo-600 hover:brightness-110"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>Ping Webhook</span>
                </button>
              </div>
              <p className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-emerald-400" />
                {siemStatus.message}
              </p>
            </div>
          </div>

          {/* Quick Actions (Simulate Event) */}
          <div className="pt-4 border-t border-slate-700/20 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400 font-mono">
              Role: <span className="text-violet-400 font-semibold">{isAuditor ? 'Auditor (Read-Only)' : 'Security Admin'}</span>
            </div>

            {!isAuditor && (
              <motion.button
                whileHover={{ scale: 1.02 }}
                whileTap={{ scale: 0.98 }}
                type="button"
                onClick={onSimulateEvent}
                className="px-4 py-2 rounded-xl text-xs font-bold text-white flex items-center gap-2 bg-gradient-to-r from-rose-600 to-amber-600 shadow-lg shadow-rose-500/20 hover:brightness-110"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Simulate Ingress Attack Handshake</span>
              </motion.button>
            )}
          </div>
        </GlassCard>
      </div>

      {/* Telemetry Filter & Real-Time Event Stream Table */}
      <GlassCard
        className="p-6 border"
        style={{
          backgroundColor: colors.cardBg,
          borderColor: colors.border,
          boxShadow: colors.shadow,
        }}
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
          <div>
            <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
              Live SPIFFE Authorization Stream
            </h3>
            <p className="text-xs text-slate-400 font-mono">
              Real-time audit log of Envoy proxy mTLS cryptographic policy evaluations
            </p>
          </div>

          {/* Multi-Dimensional Filter Bar */}
          <div className="flex flex-wrap items-center gap-2">
            <Filter className="w-3.5 h-3.5 text-slate-400" />

            {/* Severity Pills */}
            <div className="flex items-center p-1 rounded-xl border" style={{ borderColor: colors.border, backgroundColor: colors.mainBg }}>
              {['ALL', 'CRITICAL', 'WARNING', 'INFO'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className="px-2.5 py-1 rounded-lg text-[11px] font-mono font-bold transition-all"
                  style={{
                    backgroundColor: severityFilter === sev ? colors.primaryAccent : 'transparent',
                    color: severityFilter === sev ? '#FFFFFF' : colors.secondaryText,
                  }}
                >
                  {sev}
                </button>
              ))}
            </div>

            {/* Decision Filter */}
            <select
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
              className="px-3 py-1.5 rounded-xl border text-xs font-mono"
              style={{
                backgroundColor: colors.mainBg,
                borderColor: colors.border,
                color: colors.mainText,
              }}
            >
              <option value="ALL">Decision: ALL</option>
              <option value="DENY">Decision: DENY</option>
              <option value="ALLOW">Decision: ALLOW</option>
            </select>

            {/* Environment ID Filter */}
            <input
              type="text"
              placeholder="Filter Env ID..."
              value={envFilter === 'ALL' ? '' : envFilter}
              onChange={(e) => setEnvFilter(e.target.value.trim() ? e.target.value.trim() : 'ALL')}
              className="px-3 py-1.5 rounded-xl border text-xs font-mono w-32"
              style={{
                backgroundColor: colors.mainBg,
                borderColor: colors.border,
                color: colors.mainText,
              }}
            />
          </div>
        </div>

        {/* Event Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-700/30 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="pb-3 pl-2">Verdict</th>
                <th className="pb-3">Severity</th>
                <th className="pb-3">Source SPIFFE ID</th>
                <th className="pb-3">Destination SPIFFE ID</th>
                <th className="pb-3">Path / Method</th>
                <th className="pb-3">Reason</th>
                <th className="pb-3 text-right pr-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-700/15">
              {filteredEvents.map((ev, idx) => {
                const isPermitted = ev.decision === 'PERMITTED';
                const isCritical = ev.severity === 'CRITICAL';
                return (
                  <tr
                    key={ev.id || idx}
                    className="hover:bg-violet-500/5 transition-colors"
                  >
                    <td className="py-3 pl-2">
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold ${
                          isPermitted
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/25'
                            : 'bg-rose-500/15 text-rose-400 border border-rose-500/25'
                        }`}
                      >
                        {isPermitted ? 'ALLOW' : 'DENY'}
                      </span>
                    </td>
                    <td className="py-3">
                      <span
                        className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                          isCritical
                            ? 'bg-rose-500/20 text-rose-300'
                            : ev.severity === 'WARNING'
                            ? 'bg-amber-500/20 text-amber-300'
                            : 'bg-slate-500/20 text-slate-300'
                        }`}
                      >
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-3 text-violet-400 font-semibold max-w-[180px] truncate" title={ev.source_identity}>
                      {ev.source_identity || '—'}
                    </td>
                    <td className="py-3 text-cyan-400 font-semibold max-w-[180px] truncate" title={ev.destination_identity}>
                      {ev.destination_identity || '—'}
                    </td>
                    <td className="py-3 text-slate-300">
                      <span className="font-bold text-violet-300">{ev.protocol || 'HTTP'}</span> {ev.path || '/'}
                    </td>
                    <td className="py-3 text-slate-400 max-w-[200px] truncate">
                      {ev.decision}
                    </td>
                    <td className="py-3 text-right pr-2 text-slate-500 text-[10px]">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : 'Just now'}
                    </td>
                  </tr>
                );
              })}
              {filteredEvents.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 font-mono">
                    No security events match the current filter selection.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </GlassCard>
    </div>
  );
};
