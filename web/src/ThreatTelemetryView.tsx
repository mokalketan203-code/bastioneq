import React from 'react';
import { 
  Activity, Radio, ShieldAlert, AlertTriangle, ShieldCheck, 
  Send, Lock, Play
} from 'lucide-react';
import { ThemeColors } from './theme';
import { SecurityEvent, SecurityStats } from './types';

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
  const cardStyle = {
    backgroundColor: colors.cardBg,
    borderColor: colors.border,
    boxShadow: colors.shadow,
  };

  const primaryGradientBtn = {
    background: `linear-gradient(135deg, ${colors.primaryAccent} 0%, ${colors.electricBlue} 100%)`,
    color: '#FFFFFF',
  };

  const filteredEvents = events.filter((ev) => {
    if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
    if (decisionFilter === 'DENY' && ev.decision === 'PERMITTED') return false;
    if (decisionFilter === 'ALLOW' && ev.decision !== 'PERMITTED') return false;
    if (envFilter !== 'ALL' && ev.environment_id !== envFilter) return false;
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Header Banner */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span
              style={{
                fontSize: '11px',
                fontFamily: "'JetBrains Mono', monospace",
                padding: '2px 10px',
                borderRadius: '8px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.badgeBg,
                color: colors.softPurple,
                fontWeight: 600,
              }}
            >
              REAL-TIME ENVOY xDS TELEMETRY
            </span>
          </div>
          <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText }}>
            Threat & Telemetry Dashboard
          </h1>
          <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
            Continuous mTLS SPIFFE identity verification and Layer-7 RBAC enforcement across global clusters.
          </p>
        </div>

        <button
          onClick={onSimulateEvent}
          style={{
            ...primaryGradientBtn,
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '10px 18px',
            borderRadius: '12px',
            fontSize: '13px',
            fontWeight: 600,
            border: 'none',
            cursor: 'pointer',
          }}
        >
          <Radio style={{ width: '16px', height: '16px' }} />
          <span>Simulate Live Mesh Probe</span>
        </button>
      </div>

      {/* 4 Summary Stat KPIs */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px' }}>
        {[
          {
            label: 'Total Mesh Requests (24h)',
            value: stats ? stats.total_events.toLocaleString() : '148,920',
            delta: '+6.4% vs baseline',
            icon: Activity,
            accent: colors.electricBlue,
          },
          {
            label: 'Blocked Zero-Trust Attacks',
            value: stats ? stats.denied_count.toLocaleString() : '42,819',
            delta: '100% mTLS SVID verified',
            icon: ShieldAlert,
            accent: colors.primaryAccent,
          },
          {
            label: 'Critical Security Alerts',
            value: stats ? stats.critical_alerts.toLocaleString() : '0',
            delta: 'Zero-trust isolation active',
            icon: AlertTriangle,
            accent: colors.danger,
          },
          {
            label: 'Enforced Workloads',
            value: '100% Healthy',
            delta: 'Envoy xDS ADS synchronized',
            icon: ShieldCheck,
            accent: colors.success,
          },
        ].map((kpi, idx) => {
          const Icon = kpi.icon;
          return (
            <div
              key={idx}
              style={{
                ...cardStyle,
                padding: '20px',
                borderRadius: '16px',
                border: `1px solid ${colors.border}`,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <span style={{ fontSize: '12px', fontWeight: 500, color: colors.secondaryText }}>{kpi.label}</span>
                <div
                  style={{
                    width: '32px',
                    height: '32px',
                    borderRadius: '10px',
                    backgroundColor: colors.elevatedCard,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <Icon style={{ width: '16px', height: '16px', color: kpi.accent }} />
                </div>
              </div>
              <div style={{ fontSize: '24px', fontWeight: 800, fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>
                {kpi.value}
              </div>
              <div style={{ fontSize: '11px', marginTop: '6px', color: colors.secondaryText }}>{kpi.delta}</div>
            </div>
          );
        })}
      </div>

      {/* SIEM Alert Forwarding Card */}
      <div
        style={{
          ...cardStyle,
          padding: '20px',
          borderRadius: '16px',
          border: `1px solid ${colors.border}`,
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Send style={{ width: '16px', height: '16px', color: colors.electricBlue }} />
              <h2 style={{ fontSize: '14px', fontWeight: 700, color: colors.mainText }}>SIEM Alert Forwarding & Webhook Sink</h2>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  padding: '2px 8px',
                  borderRadius: '6px',
                  backgroundColor: colors.successBg,
                  color: colors.success,
                  fontWeight: 600,
                }}
              >
                <Lock style={{ width: '12px', height: '12px' }} /> TLS 1.3 Active
              </span>
            </div>
            <p style={{ fontSize: '12px', marginTop: '4px', color: colors.secondaryText }}>
              Streams DENY telemetry and Four-Eyes audit events in real time to your enterprise SIEM collector.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, maxWidth: '640px', minWidth: '280px' }}>
            <input
              type="text"
              value={siemUrl}
              onChange={(e) => setSiemUrl(e.target.value)}
              disabled={isAuditor}
              style={{
                flex: 1,
                padding: '8px 14px',
                borderRadius: '10px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.mainBg,
                color: colors.mainText,
                fontSize: '12px',
                fontFamily: "'JetBrains Mono', monospace",
              }}
            />
            <button
              onClick={onTestSiemPing}
              style={{
                padding: '8px 16px',
                borderRadius: '10px',
                border: `1px solid ${colors.primaryAccent}`,
                backgroundColor: colors.elevatedCard,
                color: colors.mainText,
                fontSize: '12px',
                fontWeight: 600,
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                cursor: 'pointer',
              }}
            >
              <Play style={{ width: '14px', height: '14px', color: colors.softPurple }} />
              <span>Test Ping</span>
            </button>
          </div>
        </div>

        <div
          style={{
            marginTop: '12px',
            paddingTop: '12px',
            borderTop: `1px solid ${colors.border}`,
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: '11px',
            fontFamily: "'JetBrains Mono', monospace",
            color: colors.secondaryText,
            flexWrap: 'wrap',
            gap: '8px',
          }}
        >
          <span>Status: {siemStatus.message}</span>
          <span>Buffer: 0 dropped · Batch window: 250ms</span>
        </div>
      </div>

      {/* Telemetry Filter & Table */}
      <div style={{ ...cardStyle, borderRadius: '16px', border: `1px solid ${colors.border}`, overflow: 'hidden' }}>
        <div
          style={{
            padding: '16px 20px',
            borderBottom: `1px solid ${colors.border}`,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '12px',
          }}
        >
          <div>
            <h2 style={{ fontSize: '15px', fontWeight: 700, color: colors.mainText }}>Live Threat & Policy Decision Stream</h2>
            <p style={{ fontSize: '12px', marginTop: '2px', color: colors.secondaryText }}>
              Filter real-time SPIFFE workload authorization decisions by severity, verdict, and environment.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {/* Severity Pill Switcher */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                padding: '3px',
                borderRadius: '10px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.mainBg,
              }}
            >
              {['ALL', 'CRITICAL', 'WARNING', 'INFO'].map((sev) => (
                <button
                  key={sev}
                  onClick={() => setSeverityFilter(sev)}
                  style={{
                    padding: '4px 10px',
                    borderRadius: '7px',
                    fontSize: '11px',
                    fontFamily: "'JetBrains Mono', monospace",
                    fontWeight: 600,
                    border: 'none',
                    backgroundColor: severityFilter === sev ? colors.primaryAccent : 'transparent',
                    color: severityFilter === sev ? '#FFFFFF' : colors.secondaryText,
                    cursor: 'pointer',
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
              style={{
                padding: '6px 12px',
                borderRadius: '10px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.mainBg,
                color: colors.mainText,
                fontSize: '12px',
                fontFamily: "'JetBrains Mono', monospace",
                outline: 'none',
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
              style={{
                padding: '6px 12px',
                borderRadius: '10px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.mainBg,
                color: colors.mainText,
                fontSize: '12px',
                fontFamily: "'JetBrains Mono', monospace",
                outline: 'none',
                width: '140px',
              }}
            />
          </div>
        </div>

        {/* Table */}
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '12px' }}>
            <thead>
              <tr
                style={{
                  backgroundColor: colors.elevatedCard,
                  borderBottom: `1px solid ${colors.border}`,
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  textTransform: 'uppercase',
                  color: colors.secondaryText,
                }}
              >
                <th style={{ padding: '12px 16px' }}>Event / Time</th>
                <th style={{ padding: '12px 16px' }}>Severity</th>
                <th style={{ padding: '12px 16px' }}>Decision</th>
                <th style={{ padding: '12px 16px' }}>Identity Context</th>
                <th style={{ padding: '12px 16px' }}>Protocol & Rule</th>
              </tr>
            </thead>
            <tbody>
              {filteredEvents.map((ev, index) => {
                const isPermitted = ev.decision === 'PERMITTED';
                return (
                  <tr
                    key={ev.id || index}
                    style={{
                      borderBottom: `1px solid ${colors.border}`,
                    }}
                  >
                    <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", whiteSpace: 'nowrap' }}>
                      <div style={{ fontWeight: 600, color: colors.mainText }}>{ev.id}</div>
                      <div style={{ fontSize: '11px', color: colors.secondaryText }}>{new Date(ev.timestamp).toLocaleTimeString()}</div>
                    </td>
                    <td style={{ padding: '14px 16px', whiteSpace: 'nowrap' }}>
                      <span
                        style={{
                          fontSize: '11px',
                          fontFamily: "'JetBrains Mono', monospace",
                          fontWeight: 700,
                          padding: '3px 8px',
                          borderRadius: '6px',
                          backgroundColor:
                            ev.severity === 'CRITICAL'
                              ? colors.dangerBg
                              : ev.severity === 'WARNING'
                              ? colors.warningBg
                              : colors.blueBadgeBg,
                          color:
                            ev.severity === 'CRITICAL'
                              ? colors.danger
                              : ev.severity === 'WARNING'
                              ? colors.warning
                              : colors.electricBlue,
                        }}
                      >
                        {ev.severity}
                      </span>
                    </td>
                    <td style={{ padding: '14px 16px', whiteSpace: 'nowrap' }}>
                      <span
                        style={{
                          fontSize: '11px',
                          fontFamily: "'JetBrains Mono', monospace",
                          fontWeight: 700,
                          padding: '3px 8px',
                          borderRadius: '6px',
                          backgroundColor: isPermitted ? colors.successBg : colors.dangerBg,
                          color: isPermitted ? colors.success : colors.danger,
                        }}
                      >
                        {ev.decision}
                      </span>
                    </td>
                    <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px' }}>
                      <div>
                        <span style={{ color: colors.secondaryText }}>SRC: </span>
                        <span style={{ color: colors.mainText }}>{ev.source_identity}</span>
                      </div>
                      <div style={{ marginTop: '2px' }}>
                        <span style={{ color: colors.softPurple }}>DST: </span>
                        <span style={{ color: colors.mainText }}>{ev.destination_identity}</span>
                      </div>
                    </td>
                    <td style={{ padding: '14px 16px', color: colors.mainText }}>
                      <div style={{ fontFamily: "'JetBrains Mono', monospace" }}>{ev.protocol?.toUpperCase()} {ev.method || 'CONNECT'} {ev.path || '/*'}</div>
                      <div style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText, marginTop: '2px' }}>
                        Policy: {ev.policy_id || 'Default mTLS Invariant'}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filteredEvents.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: '32px', textAlign: 'center', color: colors.secondaryText }}>
                    No security events match the current filter selection.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
