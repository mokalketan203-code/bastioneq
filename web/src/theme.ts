/**
 * Brand Color System Tokens & Theme Palettes
 * Visual Hierarchy:
 * - 70% Neutral backgrounds (#0B0916 dark / #F7F6FB light)
 * - 20% Cards, secondary surfaces and borders (#17112B dark / #FFFFFF light)
 * - 10% Purple (#7546E8) and Electric Blue (#368BFF) accents
 */

export interface ThemeColors {
  mainBg: string;
  secondaryBg: string;
  cardBg: string;
  elevatedCard: string;
  primaryAccent: string;
  electricBlue: string;
  softPurple: string;
  mainText: string;
  secondaryText: string;
  border: string;
  badgeBg: string;
  blueBadgeBg: string;
  success: string;
  successBg: string;
  warning: string;
  warningBg: string;
  danger: string;
  dangerBg: string;
  shadow: string;
}

export const THEME_PALETTES: Record<'dark' | 'light', ThemeColors> = {
  dark: {
    mainBg: '#0B0916',
    secondaryBg: '#100B24',
    cardBg: '#17112B',
    elevatedCard: '#201737',
    primaryAccent: '#7546E8',
    electricBlue: '#368BFF',
    softPurple: '#B9A2FF',
    mainText: '#F8F7FF',
    secondaryText: '#A49AB9',
    border: '#302545',
    badgeBg: 'rgba(117, 70, 232, 0.14)',
    blueBadgeBg: 'rgba(54, 139, 255, 0.14)',
    success: '#22C55E',
    successBg: 'rgba(34, 197, 94, 0.12)',
    warning: '#F59E0B',
    warningBg: 'rgba(245, 158, 11, 0.12)',
    danger: '#EF4444',
    dangerBg: 'rgba(239, 68, 68, 0.12)',
    shadow: '0 8px 24px -6px rgba(4, 2, 12, 0.55)'
  },
  light: {
    mainBg: '#F7F6FB',
    secondaryBg: '#FFFFFF',
    cardBg: '#FFFFFF',
    elevatedCard: '#F0EDFA',
    primaryAccent: '#6941C6',
    electricBlue: '#286FEA',
    softPurple: '#8B6DCE',
    mainText: '#171329',
    secondaryText: '#6F6880',
    border: '#E7E1F0',
    badgeBg: 'rgba(105, 65, 198, 0.10)',
    blueBadgeBg: 'rgba(40, 111, 234, 0.10)',
    success: '#15803D',
    successBg: 'rgba(21, 128, 61, 0.10)',
    warning: '#B45309',
    warningBg: 'rgba(180, 83, 9, 0.10)',
    danger: '#B91C1C',
    dangerBg: 'rgba(185, 28, 28, 0.10)',
    shadow: '0 6px 20px -4px rgba(23, 19, 41, 0.06)'
  }
};

export const ROLES_METADATA: Record<string, { label: string; suite: 'governance' | 'platform'; summary: string; capabilities: string[] }> = {
  security_admin: {
    label: 'Security Admin',
    suite: 'governance',
    summary: 'Authors zero-trust policies, configures SIEM alerts, inspects Envoy xDS rules, and triggers emergency rollbacks.',
    capabilities: ['Author & Submit Drafts', 'Configure SIEM Webhooks', 'Trigger Emergency Rollback', 'Cannot Self-Approve Policies']
  },
  policy_approver: {
    label: 'Policy Approver',
    suite: 'governance',
    summary: 'Four-Eyes Separation-of-Duties gatekeeper. Reviews Envoy xDS diffs and executes formal cryptographic approvals or rejections.',
    capabilities: ['Inspect Envoy xDS Diffs', 'Cryptographic Sign & Deploy', 'Reject with Audit Reason', 'Cannot Author Draft Policies']
  },
  auditor: {
    label: 'Auditor',
    suite: 'governance',
    summary: 'Read-only compliance officer. Verifies SHA-256 hash-linked audit chains and exports signed SOC2/ISO compliance bundles.',
    capabilities: ['Read-Only Telemetry & Policies', 'Verify SHA-256 Chain Proofs', 'Export Signed JSON / CSV', 'Zero Mutation Privileges']
  },
  org_owner: {
    label: 'Org Owner',
    suite: 'platform',
    summary: 'Complete tenant sovereignty. Manages subscription, org settings, ownership transfers, and is safeguarded by Last Owner Protection.',
    capabilities: ['Full Tenant Sovereignty', 'Transfer / Delete Organization', 'Protected by Last Owner Rule', 'Manage All Team Roles']
  },
  org_admin: {
    label: 'Org Admin',
    suite: 'platform',
    summary: 'Day-to-day team administration. Issues 7-day expiring cryptographic invitations, assigns RBAC roles, and offboards members.',
    capabilities: ['Issue 7-Day Invite Tokens', 'Assign & Revoke Member Roles', 'Offboard Inactive Users', 'Cannot Delete Tenant']
  },
  platform_admin: {
    label: 'Platform Admin',
    suite: 'platform',
    summary: 'Infrastructure operator. Configures RFC 1123 trust domains, monitors /healthz & /readyz probes, and onboards SPIFFE workloads.',
    capabilities: ['Provision Environments', 'Validate RFC 1123 Domains', 'Onboard SPIFFE Workloads', 'Monitor DB & Probe Health']
  }
};
