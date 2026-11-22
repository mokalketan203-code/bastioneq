import React, { useState } from 'react';
import { 
  Terminal, History, RotateCcw, KeyRound, 
  Lock, ArrowRight, Edit3, Plus
} from 'lucide-react';
import { ThemeColors } from './theme';
import { Policy, PolicyVersion, EnvoyCompilationResult } from './types';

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

  const cardStyle = {
    backgroundColor: colors.cardBg,
    borderColor: colors.border,
    boxShadow: colors.shadow,
  };

  const primaryGradientBtn = {
    background: `linear-gradient(135deg, ${colors.primaryAccent} 0%, ${colors.electricBlue} 100%)`,
    color: '#FFFFFF',
  };

  const canDeploy = ['platform_admin', 'org_owner', 'policy_approver'].includes(currentUserRole);
  const canEdit = ['platform_admin', 'org_owner', 'security_admin'].includes(currentUserRole);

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
            FOUR-EYES SEPARATION OF DUTIES
          </span>
          <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
            Policy Lifecycle & Dual-Approval Gate
          </h1>
          <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
            Inspect compiled Envoy xDS diffs, enforce cryptographic Two-Person sign-off, and execute targeted rollbacks.
          </p>
        </div>

        {canEdit && (
          <button
            onClick={onOpenCreateModal}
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
            <Plus style={{ width: '16px', height: '16px' }} />
            <span>Author Policy Draft</span>
          </button>
        )}
      </div>

      {/* Policy Selector Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '12px' }}>
        {policies.map((pol) => {
          const isSelected = selectedPolicy?.id === pol.id;
          const statusColors: Record<string, { bg: string; text: string }> = {
            draft: { bg: colors.elevatedCard, text: colors.secondaryText },
            validated: { bg: colors.blueBadgeBg, text: colors.electricBlue },
            deployed: { bg: colors.successBg, text: colors.success },
            rolled_back: { bg: colors.warningBg, text: colors.warning },
          };
          const badgeStyle = statusColors[pol.status] || { bg: colors.elevatedCard, text: colors.secondaryText };

          return (
            <button
              key={pol.id}
              onClick={() => onSelectPolicy(pol)}
              style={{
                ...cardStyle,
                padding: '16px',
                borderRadius: '16px',
                border: `1px solid ${isSelected ? colors.primaryAccent : colors.border}`,
                backgroundColor: isSelected ? colors.elevatedCard : colors.cardBg,
                textAlign: 'left',
                cursor: 'pointer',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '12px',
              }}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <span style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", fontWeight: 700, color: colors.softPurple }}>
                    {pol.id}
                  </span>
                  <span
                    style={{
                      fontSize: '10px',
                      fontFamily: "'JetBrains Mono', monospace",
                      fontWeight: 700,
                      padding: '2px 8px',
                      borderRadius: '6px',
                      backgroundColor: badgeStyle.bg,
                      color: badgeStyle.text,
                      textTransform: 'uppercase',
                    }}
                  >
                    {pol.status}
                  </span>
                </div>
                <div style={{ fontSize: '13px', fontWeight: 700, color: colors.mainText }}>{pol.name}</div>
              </div>
              <div
                style={{
                  paddingTop: '8px',
                  borderTop: `1px solid ${colors.border}`,
                  display: 'flex',
                  justifyContent: 'space-between',
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  color: colors.secondaryText,
                }}
              >
                <span>Rules: {pol.rules?.length || 0}</span>
                <span>v{pol.current_version}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Selected Policy Approval Gate Card */}
      {selectedPolicy && (
        <div style={{ ...cardStyle, padding: '24px', borderRadius: '16px', border: `1px solid ${colors.border}` }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '20px' }}>
            <div style={{ maxWidth: '640px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '4px' }}>
                <span style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", fontWeight: 700, color: colors.softPurple }}>
                  {selectedPolicy.id}
                </span>
                <span style={{ fontSize: '16px', fontWeight: 800, color: colors.mainText }}>{selectedPolicy.name}</span>
                <span
                  style={{
                    fontSize: '11px',
                    fontFamily: "'JetBrains Mono', monospace",
                    padding: '2px 8px',
                    borderRadius: '6px',
                    backgroundColor: colors.elevatedCard,
                    border: `1px solid ${colors.border}`,
                    color: colors.secondaryText,
                  }}
                >
                  Version {selectedPolicy.current_version}
                </span>
              </div>
              <p style={{ fontSize: '13px', color: colors.secondaryText, lineHeight: '1.5' }}>
                {selectedPolicy.description || 'Enterprise Zero-Trust Envoy xDS compilation rule'}
              </p>

              {/* Author vs Approver Identity */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginTop: '12px', fontSize: '12px', flexWrap: 'wrap' }}>
                <div
                  style={{
                    padding: '6px 12px',
                    borderRadius: '10px',
                    border: `1px solid ${colors.border}`,
                    backgroundColor: colors.mainBg,
                    display: 'flex',
                    gap: '6px',
                  }}
                >
                  <span style={{ color: colors.secondaryText }}>Author:</span>
                  <span style={{ fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>Security Admin</span>
                </div>
                <ArrowRight style={{ width: '14px', height: '14px', color: colors.secondaryText }} />
                <div
                  style={{
                    padding: '6px 12px',
                    borderRadius: '10px',
                    border: `1px solid ${colors.border}`,
                    backgroundColor: colors.mainBg,
                    display: 'flex',
                    gap: '6px',
                  }}
                >
                  <span style={{ color: colors.secondaryText }}>Approver Gate:</span>
                  <span style={{ fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>
                    {canDeploy ? 'Authorized (policy_approver)' : 'Awaiting policy_approver sign-off'}
                  </span>
                </div>
              </div>
            </div>

            {/* Action Buttons */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
              {canEdit && (
                <button
                  onClick={() => onOpenEditModal(selectedPolicy)}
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
                  <Edit3 style={{ width: '16px', height: '16px' }} />
                  <span>Edit Draft</span>
                </button>
              )}

              {canDeploy ? (
                <button
                  onClick={() => onDeployPolicy(selectedPolicy.id)}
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
                  <KeyRound style={{ width: '16px', height: '16px' }} />
                  <span>Cryptographically Sign & Deploy</span>
                </button>
              ) : (
                <div
                  style={{
                    padding: '10px 16px',
                    borderRadius: '12px',
                    border: `1px solid ${colors.border}`,
                    backgroundColor: colors.elevatedCard,
                    fontSize: '12px',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    color: colors.secondaryText,
                  }}
                >
                  <Lock style={{ width: '16px', height: '16px', color: colors.warning }} />
                  <span>Four-Eyes Lock: Switch to <strong>policy_approver</strong> to sign</span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Side-by-Side Envoy xDS Diff & Compiled Preview */}
      <div style={{ ...cardStyle, borderRadius: '16px', border: `1px solid ${colors.border}`, overflow: 'hidden' }}>
        <div
          style={{
            padding: '16px 20px',
            borderBottom: `1px solid ${colors.border}`,
            backgroundColor: colors.elevatedCard,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '12px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Terminal style={{ width: '18px', height: '18px', color: colors.electricBlue }} />
            <div>
              <h2 style={{ fontSize: '14px', fontWeight: 700, color: colors.mainText }}>Side-by-Side Envoy xDS Compiled Filter</h2>
              <p style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
                LDS/RDS Network Filter Target: envoy.filters.network.rbac
              </p>
            </div>
          </div>

          <div
            style={{
              display: 'flex',
              padding: '3px',
              borderRadius: '10px',
              border: `1px solid ${colors.border}`,
              backgroundColor: colors.mainBg,
            }}
          >
            {['JSON', 'YAML'].map((fmt) => (
              <button
                key={fmt}
                onClick={() => setDiffFormat(fmt as any)}
                style={{
                  padding: '4px 12px',
                  borderRadius: '7px',
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  fontWeight: 600,
                  border: 'none',
                  backgroundColor: diffFormat === fmt ? colors.primaryAccent : 'transparent',
                  color: diffFormat === fmt ? '#FFFFFF' : colors.secondaryText,
                  cursor: 'pointer',
                }}
              >
                Envoy {fmt}
              </button>
            ))}
          </div>
        </div>

        <div style={{ padding: '20px', backgroundColor: colors.mainBg }}>
          <pre
            style={{
              padding: '16px',
              borderRadius: '12px',
              border: `1px solid ${colors.border}`,
              backgroundColor: colors.secondaryBg,
              color: colors.softPurple,
              fontFamily: "'JetBrains Mono', monospace",
              fontSize: '12px',
              lineHeight: '1.6',
              overflowX: 'auto',
              maxHeight: '400px',
            }}
          >
            {compiledXDS
              ? JSON.stringify(compiledXDS.envoy_rbac || compiledXDS, null, 2)
              : '// Select a policy to view compiled Envoy xDS network filter rules...'}
          </pre>
        </div>
      </div>

      {/* Revision History & Emergency Rollback Timeline */}
      <div style={{ ...cardStyle, padding: '24px', borderRadius: '16px', border: `1px solid ${colors.border}` }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <History style={{ width: '18px', height: '18px', color: colors.softPurple }} />
            <h2 style={{ fontSize: '15px', fontWeight: 700, color: colors.mainText }}>Revision History & Targeted Rollback</h2>
          </div>
          <span style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
            Instant xDS ADS Snapshot Revert
          </span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {policyVersions.map((ver) => {
            const isCurrent = ver.version === selectedPolicy?.current_version;
            return (
              <div
                key={ver.id || ver.version}
                style={{
                  padding: '16px',
                  borderRadius: '12px',
                  border: `1px solid ${isCurrent ? colors.primaryAccent : colors.border}`,
                  backgroundColor: isCurrent ? colors.elevatedCard : colors.mainBg,
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '12px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                  <div
                    style={{
                      width: '10px',
                      height: '10px',
                      borderRadius: '50%',
                      backgroundColor: isCurrent ? colors.success : colors.secondaryText,
                      marginTop: '4px',
                    }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span style={{ fontSize: '13px', fontWeight: 700, fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>
                        Version {ver.version}
                      </span>
                      {isCurrent && (
                        <span
                          style={{
                            fontSize: '10px',
                            fontFamily: "'JetBrains Mono', monospace",
                            padding: '2px 8px',
                            borderRadius: '6px',
                            backgroundColor: colors.successBg,
                            color: colors.success,
                            fontWeight: 700,
                          }}
                        >
                          DEPLOYED LIVE
                        </span>
                      )}
                      <span style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
                        · {new Date(ver.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p style={{ fontSize: '12px', color: colors.secondaryText, marginTop: '4px' }}>
                      {ver.change_summary || 'Rule set update'}
                    </p>
                  </div>
                </div>

                {!isCurrent && canDeploy && (
                  <button
                    onClick={() => onRollbackPolicy(selectedPolicy!.id, ver.version)}
                    style={{
                      padding: '8px 14px',
                      borderRadius: '10px',
                      border: `1px solid ${colors.border}`,
                      backgroundColor: colors.cardBg,
                      color: colors.mainText,
                      fontSize: '12px',
                      fontWeight: 600,
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      cursor: 'pointer',
                    }}
                  >
                    <RotateCcw style={{ width: '14px', height: '14px', color: colors.warning }} />
                    <span>Rollback to v{ver.version}</span>
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
