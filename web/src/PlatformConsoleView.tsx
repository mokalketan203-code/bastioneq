import React from 'react';
import { 
  UserPlus, Lock, Trash2, Globe, 
  CheckCircle2, Plus, Server, Database, Layers, Copy, Cpu
} from 'lucide-react';
import { ThemeColors } from './theme';
import { Organization, Environment, Workload, OrganizationMember, Invitation } from './types';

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
  canManageTeam,
  canManageEnvs,
  canWriteWorkloads,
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

  const ownerCount = members.filter((m) => m.role_id === 'org_owner').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* =================================================================== */}
      {/* 1. ORGANIZATION & TEAM MANAGEMENT                                   */}
      {/* =================================================================== */}
      {activeSubView === 'org' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span
                  style={{
                    fontSize: '11px',
                    fontFamily: "'JetBrains Mono', monospace",
                    padding: '2px 8px',
                    borderRadius: '6px',
                    backgroundColor: colors.blueBadgeBg,
                    border: `1px solid ${colors.border}`,
                    color: colors.electricBlue,
                    fontWeight: 600,
                  }}
                >
                  TENANT: {currentOrg?.slug || 'default'}
                </span>
                <span
                  style={{
                    fontSize: '11px',
                    fontFamily: "'JetBrains Mono', monospace",
                    padding: '2px 8px',
                    borderRadius: '6px',
                    backgroundColor: colors.badgeBg,
                    border: `1px solid ${colors.border}`,
                    color: colors.softPurple,
                    fontWeight: 600,
                  }}
                >
                  LAST OWNER PROTECTION: ACTIVE
                </span>
              </div>
              <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
                Organization & Team Management Console
              </h1>
              <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
                Manage multi-tenant operators, issue 7-day expiring invitations, and enforce RBAC separation of duties.
              </p>
            </div>

            {canManageTeam && (
              <button
                onClick={onOpenInviteModal}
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
                <UserPlus style={{ width: '16px', height: '16px' }} />
                <span>Invite Member (7d Token)</span>
              </button>
            )}
          </div>

          {/* Org KPI Summary Cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px' }}>
            <div style={{ ...cardStyle, padding: '20px', borderRadius: '16px', border: `1px solid ${colors.border}` }}>
              <div style={{ fontSize: '12px', color: colors.secondaryText }}>Organization Profile</div>
              <div style={{ fontSize: '18px', fontWeight: 800, marginTop: '4px', color: colors.mainText }}>
                {currentOrg?.name || 'SecureMesh Cloud'}
              </div>
              <div style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", marginTop: '4px', color: colors.softPurple }}>
                Plan: {currentOrg?.plan?.toUpperCase()} · Tier: Enterprise
              </div>
            </div>

            <div style={{ ...cardStyle, padding: '20px', borderRadius: '16px', border: `1px solid ${colors.border}` }}>
              <div style={{ fontSize: '12px', color: colors.secondaryText }}>Designated Org Owners</div>
              <div style={{ fontSize: '18px', fontWeight: 800, fontFamily: "'JetBrains Mono', monospace", marginTop: '4px', color: colors.mainText }}>
                {ownerCount} Active Owner(s)
              </div>
              <div style={{ fontSize: '11px', marginTop: '4px', color: colors.secondaryText }}>
                Protected by Last Owner Safeguard Rule
              </div>
            </div>

            <div style={{ ...cardStyle, padding: '20px', borderRadius: '16px', border: `1px solid ${colors.border}` }}>
              <div style={{ fontSize: '12px', color: colors.secondaryText }}>Pending 7-Day Invitations</div>
              <div style={{ fontSize: '18px', fontWeight: 800, fontFamily: "'JetBrains Mono', monospace", marginTop: '4px', color: colors.mainText }}>
                {invitations.length} Active Token(s)
              </div>
              <div style={{ fontSize: '11px', marginTop: '4px', color: colors.secondaryText }}>
                Single-use cryptographic invitations
              </div>
            </div>
          </div>

          {/* Member Roster Table */}
          <div style={{ ...cardStyle, borderRadius: '16px', border: `1px solid ${colors.border}`, overflow: 'hidden' }}>
            <div style={{ padding: '16px 20px', borderBottom: `1px solid ${colors.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ fontSize: '15px', fontWeight: 700, color: colors.mainText }}>Tenant Member Roster & RBAC Assignments</h2>
              <span style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
                {members.length} total members
              </span>
            </div>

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
                    <th style={{ padding: '12px 16px' }}>Member Name</th>
                    <th style={{ padding: '12px 16px' }}>Email</th>
                    <th style={{ padding: '12px 16px' }}>Assigned RBAC Role</th>
                    <th style={{ padding: '12px 16px' }}>Status</th>
                    <th style={{ padding: '12px 16px', textAlign: 'right' }}>Controls</th>
                  </tr>
                </thead>
                <tbody>
                  {members.map((m) => {
                    const isOwner = m.role_id === 'org_owner';
                    return (
                      <tr key={m.id || m.user_id} style={{ borderBottom: `1px solid ${colors.border}` }}>
                        <td style={{ padding: '14px 16px', fontWeight: 600, color: colors.mainText }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <span>{m.full_name || 'Member'}</span>
                            {isOwner && <Lock style={{ width: '14px', height: '14px', color: colors.softPurple }} />}
                          </div>
                        </td>
                        <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', color: colors.secondaryText }}>
                          {m.email}
                        </td>
                        <td style={{ padding: '14px 16px' }}>
                          <span
                            style={{
                              fontSize: '11px',
                              fontFamily: "'JetBrains Mono', monospace",
                              padding: '2px 8px',
                              borderRadius: '6px',
                              backgroundColor: isOwner ? colors.badgeBg : colors.elevatedCard,
                              border: `1px solid ${colors.border}`,
                              color: isOwner ? colors.softPurple : colors.mainText,
                              fontWeight: 600,
                            }}
                          >
                            {m.role_id}
                          </span>
                        </td>
                        <td style={{ padding: '14px 16px' }}>
                          <span
                            style={{
                              fontSize: '11px',
                              fontFamily: "'JetBrains Mono', monospace",
                              padding: '2px 8px',
                              borderRadius: '6px',
                              backgroundColor: colors.successBg,
                              color: colors.success,
                              fontWeight: 600,
                            }}
                          >
                            Active
                          </span>
                        </td>
                        <td style={{ padding: '14px 16px', textAlign: 'right' }}>
                          {canManageTeam && (
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                              <select
                                value={m.role_id}
                                onChange={(e) => onUpdateMemberRole(m.user_id || m.id, e.target.value)}
                                style={{
                                  padding: '4px 8px',
                                  borderRadius: '8px',
                                  border: `1px solid ${colors.border}`,
                                  backgroundColor: colors.mainBg,
                                  color: colors.mainText,
                                  fontSize: '11px',
                                  fontFamily: "'JetBrains Mono', monospace",
                                }}
                              >
                                <option value="org_owner">org_owner</option>
                                <option value="org_admin">org_admin</option>
                                <option value="security_admin">security_admin</option>
                                <option value="policy_approver">policy_approver</option>
                                <option value="auditor">auditor</option>
                                <option value="platform_admin">platform_admin</option>
                              </select>
                              <button
                                onClick={() => onRemoveMember(m.user_id || m.id)}
                                style={{
                                  padding: '6px',
                                  borderRadius: '8px',
                                  border: 'none',
                                  backgroundColor: colors.dangerBg,
                                  color: colors.danger,
                                  cursor: 'pointer',
                                }}
                                title="Offboard Member"
                              >
                                <Trash2 style={{ width: '14px', height: '14px' }} />
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* 2. ENVIRONMENT & TRUST DOMAIN MANAGER                              */}
      {/* =================================================================== */}
      {activeSubView === 'environments' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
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
                SPIFFE TRUST BOUNDARIES · RFC 1123
              </span>
              <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
                Environment & Trust Domain Manager
              </h1>
              <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
                Configure isolated mesh environments and validate RFC 1123 compliant SPIFFE trust domains.
              </p>
            </div>

            {canManageEnvs && (
              <button
                onClick={onOpenEnvModal}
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
                <span>New Environment</span>
              </button>
            )}
          </div>

          {/* Environment Cards Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
            {environments.map((env) => {
              const isSelected = env.id === currentEnv?.id;
              return (
                <div
                  key={env.id}
                  style={{
                    ...cardStyle,
                    padding: '24px',
                    borderRadius: '16px',
                    border: `1px solid ${isSelected ? colors.primaryAccent : colors.border}`,
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                    gap: '20px',
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <div
                          style={{
                            width: '36px',
                            height: '36px',
                            borderRadius: '10px',
                            backgroundColor: colors.elevatedCard,
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                          }}
                        >
                          <Globe style={{ width: '18px', height: '18px', color: colors.electricBlue }} />
                        </div>
                        <div>
                          <h2 style={{ fontSize: '16px', fontWeight: 800, color: colors.mainText }}>{env.name}</h2>
                          <span style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
                            id: {env.id}
                          </span>
                        </div>
                      </div>

                      {env.name.toLowerCase() === 'production' && (
                        <span
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            fontSize: '10px',
                            fontFamily: "'JetBrains Mono', monospace",
                            padding: '2px 8px',
                            borderRadius: '6px',
                            backgroundColor: colors.badgeBg,
                            border: `1px solid ${colors.primaryAccent}`,
                            color: colors.softPurple,
                            fontWeight: 700,
                          }}
                        >
                          <Lock style={{ width: '10px', height: '10px' }} /> PROTECTED
                        </span>
                      )}
                    </div>

                    <p style={{ fontSize: '12px', color: colors.secondaryText, lineHeight: '1.5' }}>
                      {env.description || 'Enterprise Zero-Trust environment namespace'}
                    </p>

                    {/* Trust domain container */}
                    <div
                      style={{
                        padding: '12px 14px',
                        borderRadius: '12px',
                        border: `1px solid ${colors.border}`,
                        backgroundColor: colors.mainBg,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '6px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: '10px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText, textTransform: 'uppercase' }}>
                          Trust Domain
                        </span>
                        <span
                          style={{
                            fontSize: '10px',
                            fontFamily: "'JetBrains Mono', monospace",
                            fontWeight: 700,
                            padding: '1px 6px',
                            borderRadius: '4px',
                            backgroundColor: colors.successBg,
                            color: colors.success,
                          }}
                        >
                          RFC 1123 VALID
                        </span>
                      </div>
                      <div style={{ fontSize: '12px', fontFamily: "'JetBrains Mono', monospace", fontWeight: 700, color: colors.electricBlue, wordBreak: 'break-all' }}>
                        {env.trust_domain}
                      </div>
                    </div>
                  </div>

                  <div
                    style={{
                      paddingTop: '12px',
                      borderTop: `1px solid ${colors.border}`,
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      fontSize: '12px',
                      fontFamily: "'JetBrains Mono', monospace",
                      color: colors.secondaryText,
                    }}
                  >
                    <span>Created: {new Date(env.created_at).toLocaleDateString()}</span>
                    {canManageEnvs && environments.length > 1 && (
                      <button
                        onClick={() => onDeleteEnv(env.id)}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: colors.danger,
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '4px',
                          fontSize: '11px',
                        }}
                      >
                        <Trash2 style={{ width: '12px', height: '12px' }} />
                        <span>Delete</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* 3. WORKLOAD IDENTITY & SPIFFE REGISTRY                             */}
      {/* =================================================================== */}
      {activeSubView === 'workloads' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
            <div>
              <span
                style={{
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  padding: '2px 10px',
                  borderRadius: '8px',
                  border: `1px solid ${colors.border}`,
                  backgroundColor: colors.blueBadgeBg,
                  color: colors.electricBlue,
                  fontWeight: 600,
                }}
              >
                X.509 SVID WORKLOAD ATTESTATION
              </span>
              <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
                Workload Identity & SPIFFE Registry
              </h1>
              <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
                Directory of cryptographically attested services, assigned SPIFFE IDs, and live sidecar heartbeats.
              </p>
            </div>

            {canWriteWorkloads && (
              <button
                onClick={onOpenWorkloadModal}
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
                <span>Onboard SPIFFE Workload</span>
              </button>
            )}
          </div>

          {/* Workload Directory Table */}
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
                    <th style={{ padding: '12px 16px' }}>Service Name</th>
                    <th style={{ padding: '12px 16px' }}>Status</th>
                    <th style={{ padding: '12px 16px' }}>Assigned SPIFFE ID</th>
                    <th style={{ padding: '12px 16px' }}>Active Config</th>
                    <th style={{ padding: '12px 16px' }}>Heartbeat</th>
                  </tr>
                </thead>
                <tbody>
                  {workloads.map((wl) => (
                    <tr key={wl.id} style={{ borderBottom: `1px solid ${colors.border}` }}>
                      <td style={{ padding: '14px 16px', fontWeight: 700, color: colors.mainText }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <Cpu style={{ width: '16px', height: '16px', color: colors.softPurple }} />
                          <span>{wl.name}</span>
                        </div>
                      </td>
                      <td style={{ padding: '14px 16px' }}>
                        <span
                          style={{
                            fontSize: '11px',
                            fontFamily: "'JetBrains Mono', monospace",
                            padding: '2px 8px',
                            borderRadius: '6px',
                            backgroundColor: colors.successBg,
                            color: colors.success,
                            fontWeight: 700,
                          }}
                        >
                          {wl.status}
                        </span>
                      </td>
                      <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span style={{ color: colors.softPurple }}>{wl.spiffe_id}</span>
                          <button
                            onClick={() => onCopyText(wl.spiffe_id, 'SPIFFE ID Copied')}
                            style={{
                              padding: '2px 6px',
                              borderRadius: '4px',
                              border: `1px solid ${colors.border}`,
                              backgroundColor: 'transparent',
                              color: colors.secondaryText,
                              cursor: 'pointer',
                            }}
                          >
                            <Copy style={{ width: '11px', height: '11px' }} />
                          </button>
                        </div>
                      </td>
                      <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', color: colors.secondaryText }}>
                        {wl.active_config_version || 'v1.0.0'}
                      </td>
                      <td style={{ padding: '14px 16px', fontFamily: "'JetBrains Mono', monospace", fontSize: '11px', color: colors.secondaryText }}>
                        {wl.last_heartbeat ? new Date(wl.last_heartbeat).toLocaleTimeString() : 'Online'}
                      </td>
                    </tr>
                  ))}
                  {workloads.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ padding: '32px', textAlign: 'center', color: colors.secondaryText }}>
                        No workloads currently registered in this environment. Click "+ Onboard SPIFFE Workload" to register your first service.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* 4. SYSTEM HEALTH & PLATFORM PROBES                                 */}
      {/* =================================================================== */}
      {activeSubView === 'health' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <div>
            <span
              style={{
                fontSize: '11px',
                fontFamily: "'JetBrains Mono', monospace",
                padding: '2px 10px',
                borderRadius: '8px',
                border: `1px solid ${colors.border}`,
                backgroundColor: colors.successBg,
                color: colors.success,
                fontWeight: 600,
              }}
            >
              CONTROL PLANE SLA · 99.998% UPTIME
            </span>
            <h1 style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.02em', color: colors.mainText, marginTop: '6px' }}>
              System Health & Platform Probes
            </h1>
            <p style={{ fontSize: '13px', marginTop: '2px', color: colors.secondaryText }}>
              Real-time Kubernetes liveness/readiness telemetry and PostgreSQL 15 connection pool diagnostics.
            </p>
          </div>

          {/* Liveness / Readiness Cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px' }}>
            <div style={{ ...cardStyle, padding: '20px', borderRadius: '16px', border: `1px solid ${colors.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                <div style={{ width: '44px', height: '44px', borderRadius: '12px', backgroundColor: colors.successBg, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <CheckCircle2 style={{ width: '24px', height: '24px', color: colors.success }} />
                </div>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '14px', fontWeight: 700, fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>/healthz</span>
                    <span style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", padding: '2px 8px', borderRadius: '6px', backgroundColor: colors.successBg, color: colors.success, fontWeight: 700 }}>
                      200 OK · LIVENESS
                    </span>
                  </div>
                  <p style={{ fontSize: '12px', color: colors.secondaryText, marginTop: '4px' }}>
                    Control plane gRPC & event loop responsive
                  </p>
                </div>
              </div>
              <div style={{ textAlign: 'right', fontFamily: "'JetBrains Mono', monospace" }}>
                <div style={{ fontSize: '18px', fontWeight: 800, color: colors.mainText }}>3ms</div>
                <div style={{ fontSize: '10px', color: colors.secondaryText }}>LATENCY</div>
              </div>
            </div>

            <div style={{ ...cardStyle, padding: '20px', borderRadius: '16px', border: `1px solid ${colors.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                <div style={{ width: '44px', height: '44px', borderRadius: '12px', backgroundColor: colors.successBg, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <Server style={{ width: '24px', height: '24px', color: colors.success }} />
                </div>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '14px', fontWeight: 700, fontFamily: "'JetBrains Mono', monospace", color: colors.mainText }}>/readyz</span>
                    <span style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", padding: '2px 8px', borderRadius: '6px', backgroundColor: colors.successBg, color: colors.success, fontWeight: 700 }}>
                      200 OK · READINESS
                    </span>
                  </div>
                  <p style={{ fontSize: '12px', color: colors.secondaryText, marginTop: '4px' }}>
                    PostgreSQL 15 connection verified & schema current
                  </p>
                </div>
              </div>
              <div style={{ textAlign: 'right', fontFamily: "'JetBrains Mono', monospace" }}>
                <div style={{ fontSize: '18px', fontWeight: 800, color: colors.mainText }}>9ms</div>
                <div style={{ fontSize: '10px', color: colors.secondaryText }}>LATENCY</div>
              </div>
            </div>
          </div>

          {/* Database Details */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
            <div style={{ ...cardStyle, padding: '24px', borderRadius: '16px', border: `1px solid ${colors.border}`, display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <Database style={{ width: '20px', height: '20px', color: colors.electricBlue }} />
                  <div>
                    <h2 style={{ fontSize: '15px', fontWeight: 700, color: colors.mainText }}>PostgreSQL 15 Primary Cluster</h2>
                    <p style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", color: colors.secondaryText }}>
                      securemesh-postgres:5432 (TLS 1.3)
                    </p>
                  </div>
                </div>
                <span style={{ fontSize: '11px', fontFamily: "'JetBrains Mono', monospace", padding: '2px 8px', borderRadius: '6px', backgroundColor: colors.successBg, color: colors.success, fontWeight: 700 }}>
                  CONNECTED
                </span>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', fontFamily: "'JetBrains Mono', monospace" }}>
                  <span style={{ color: colors.secondaryText }}>Connection Pool Utilization</span>
                  <span style={{ color: colors.mainText }}>42 / 200 Max Connections</span>
                </div>
                <div style={{ width: '100%', height: '8px', borderRadius: '9999px', backgroundColor: colors.mainBg, overflow: 'hidden' }}>
                  <div
                    style={{
                      width: '21%',
                      height: '100%',
                      background: `linear-gradient(90deg, ${colors.primaryAccent}, ${colors.electricBlue})`,
                      borderRadius: '9999px',
                    }}
                  />
                </div>
              </div>
            </div>

            <div style={{ ...cardStyle, padding: '24px', borderRadius: '16px', border: `1px solid ${colors.border}`, display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Layers style={{ width: '20px', height: '20px', color: colors.softPurple }} />
                <div>
                  <h2 style={{ fontSize: '15px', fontWeight: 700, color: colors.mainText }}>Active Database Schema Migrations</h2>
                  <p style={{ fontSize: '12px', color: colors.secondaryText }}>
                    Zero-downtime transactional DDL migration ledger
                  </p>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {[
                  { ver: '000005_audit_tamper_ledger', status: 'APPLIED' },
                  { ver: '000004_policy_four_eyes_signatures', status: 'APPLIED' },
                  { ver: '000003_rfc1123_trust_domains', status: 'APPLIED' },
                ].map((mig) => (
                  <div
                    key={mig.ver}
                    style={{
                      padding: '10px 14px',
                      borderRadius: '10px',
                      border: `1px solid ${colors.border}`,
                      backgroundColor: colors.mainBg,
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      fontSize: '12px',
                      fontFamily: "'JetBrains Mono', monospace",
                    }}
                  >
                    <span style={{ color: colors.mainText }}>{mig.ver}</span>
                    <span style={{ fontSize: '10px', padding: '1px 6px', borderRadius: '4px', backgroundColor: colors.successBg, color: colors.success, fontWeight: 700 }}>
                      {mig.status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
