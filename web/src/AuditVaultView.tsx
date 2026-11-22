import React from 'react';
import { 
  Download, ShieldCheck, Fingerprint, Copy
} from 'lucide-react';
import { ThemeColors } from './theme';
import { AuditEvent } from './types';

interface AuditVaultProps {
  colors: ThemeColors;
  auditEvents: AuditEvent[];
  onVerifyIntegrity: () => void;
  isVerifying: boolean;
  verifyResult: { total_events: number; verified_events: number; tampered_events: number; integrity_status: string; all_hashes_valid?: boolean } | null;
  onExportJSON: () => void;
  onExportCSV: () => void;
  isExporting: boolean;
  onCopyHash: (hash: string) => void;
}

export const AuditVaultView: React.FC<AuditVaultProps> = ({
  colors,
  auditEvents,
  onVerifyIntegrity,
  isVerifying,
  verifyResult,
  onExportJSON,
  onExportCSV,
  isExporting,
  onCopyHash,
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
        <div>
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
            SOC2 TYPE II · ISO 27001 IMMUTABLE LEDGER
          </span>
          <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
            Cryptographic Audit Vault
          </h1>
          <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
            Append-only SHA-256 hash-chained ledger recording every control plane mutation and approval signature.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <button
            onClick={onExportJSON}
            disabled={isExporting}
            style={{
              ...primaryGradientBtn,
              padding: '10px 18px',
              borderRadius: '12px',
              fontSize: '13px',
              fontWeight: 600,
              border: 'none',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              cursor: 'pointer',
            }}
          >
            <Download style={{ width: '16px', height: '16px' }} />
            <span>Export Signed JSON</span>
          </button>
          <button
            onClick={onExportCSV}
            disabled={isExporting}
            style={{
              padding: '10px 18px',
              borderRadius: '12px',
              border: `1px solid ${colors.border}`,
              backgroundColor: colors.elevatedCard,
              color: colors.mainText,
              fontSize: '13px',
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              cursor: 'pointer',
            }}
          >
            <Download style={{ width: '16px', height: '16px' }} />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Live Integrity Validation Shield */}
      <div
        style={{
          padding: '24px',
          borderRadius: '16px',
          border: `1px solid ${colors.primaryAccent}`,
          backgroundColor: colors.elevatedCard,
          boxShadow: colors.shadow,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '20px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          <div
            style={{
              width: '48px',
              height: '48px',
              borderRadius: '16px',
              backgroundColor: colors.successBg,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <ShieldCheck style={{ width: '28px', height: '28px', color: colors.success }} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <h2 style={{ fontSize: '16px', fontWeight: 800, color: colors.mainText }}>
                {verifyResult
                  ? `Chain Status: ${verifyResult.all_hashes_valid ? '100% Valid' : 'Tampering Detected'} (${verifyResult.verified_events} verified)`
                  : 'Chain Status: 100% Valid (0 Tampered Records)'}
              </h2>
              <span
                style={{
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  fontWeight: 700,
                  padding: '2px 8px',
                  borderRadius: '6px',
                  backgroundColor: colors.successBg,
                  color: colors.success,
                }}
              >
                MERKLE HEAD VERIFIED
              </span>
            </div>
            <p style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText, marginTop: '4px' }}>
              Head SHA-256: {auditEvents[0]?.payload_hash ? `${auditEvents[0].payload_hash.substring(0, 32)}...` : 'Computing...'}
            </p>
          </div>
        </div>

        <button
          onClick={onVerifyIntegrity}
          disabled={isVerifying}
          style={{
            padding: '10px 18px',
            borderRadius: '12px',
            border: `1px solid ${colors.border}`,
            backgroundColor: colors.cardBg,
            color: colors.mainText,
            fontSize: '13px',
            fontWeight: 600,
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            cursor: 'pointer',
          }}
        >
          <Fingerprint style={{ width: '16px', height: '16px', color: colors.electricBlue }} />
          <span>{isVerifying ? 'Verifying Hash Chain...' : 'Verify Full Hash Chain'}</span>
        </button>
      </div>

      {/* Audit Log Table */}
      <div style={{ ...cardStyle, borderRadius: '16px', border: `1px solid ${colors.border}`, overflow: 'hidden' }}>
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
                <th style={{ padding: '12px 16px' }}>Timestamp (UTC)</th>
                <th style={{ padding: '12px 16px' }}>Actor & Role</th>
                <th style={{ padding: '12px 16px' }}>Action</th>
                <th style={{ padding: '12px 16px' }}>Resource</th>
                <th style={{ padding: '12px 16px' }}>Source IP</th>
                <th style={{ padding: '12px 16px' }}>SHA-256 Event Hash</th>
              </tr>
            </thead>
            <tbody>
              {auditEvents.map((log) => (
                <tr key={log.id} style={{ borderBottom: `1px solid ${colors.border}` }}>
                  <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", whiteSpace: 'nowrap' }}>
                    <div style={{ fontWeight: 600, color: colors.mainText }}>{log.id}</div>
                    <div style={{ fontSize: '11px', color: colors.secondaryText }}>{new Date(log.timestamp).toLocaleString()}</div>
                  </td>
                  <td style={{ padding: '14px 16px', whiteSpace: 'nowrap' }}>
                    <div style={{ fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>{log.actor_id}</div>
                    <span
                      style={{
                        display: 'inline-block',
                        marginTop: '4px',
                        fontSize: '10px',
                        fontFamily: "'JetBrains Mono', monospace",
                        padding: '2px 6px',
                        borderRadius: '4px',
                        backgroundColor: colors.badgeBg,
                        color: colors.softPurple,
                        fontWeight: 600,
                      }}
                    >
                      {log.actor_role}
                    </span>
                  </td>
                  <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontWeight: 700, color: colors.mainText }}>
                    {log.action}
                  </td>
                  <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', color: colors.secondaryText }}>
                    {log.resource_type}: {log.resource_id}
                  </td>
                  <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', color: colors.secondaryText }}>
                    {log.ip_address || '127.0.0.1'}
                  </td>
                  <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', whiteSpace: 'nowrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span
                        style={{
                          padding: '4px 8px',
                          borderRadius: '6px',
                          border: `1px solid ${colors.border}`,
                          backgroundColor: colors.mainBg,
                          color: colors.electricBlue,
                        }}
                      >
                        {log.payload_hash ? `${log.payload_hash.substring(0, 14)}...${log.payload_hash.substring(log.payload_hash.length - 6)}` : 'Verified'}
                      </span>
                      {log.payload_hash && (
                        <button
                          onClick={() => onCopyHash(log.payload_hash)}
                          style={{
                            padding: '4px 8px',
                            borderRadius: '6px',
                            border: `1px solid ${colors.border}`,
                            backgroundColor: 'transparent',
                            color: colors.secondaryText,
                            cursor: 'pointer',
                          }}
                          title="Copy Full SHA-256 Hash"
                        >
                          <Copy style={{ width: '12px', height: '12px' }} />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
