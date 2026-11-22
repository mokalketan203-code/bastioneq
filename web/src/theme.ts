/**
 * Brand Color System Tokens & Theme Palettes
 * Visual Hierarchy:
 * - 70% Neutral backgrounds (#07050E ultra-deep void dark / #F7F6FB light)
 * - 20% Cards, frosted surfaces and spec-borders (#130E26 dark / #FFFFFF light)
 * - 10% Vibrant Violet (#8B5CF6) and Electric Cyan (#06B6D4) accents
 */

export interface ThemeColors {
  mainBg: string;
  secondaryBg: string;
  cardBg: string;
  glassBg: string;
  glassBorder: string;
  elevatedCard: string;
  primaryAccent: string;
  electricBlue: string;
  cyanAccent: string;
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
  glowShadow: string;
}

export const THEME_PALETTES: Record<'dark' | 'light', ThemeColors> = {
  dark: {
    mainBg: '#07050E',
    secondaryBg: '#0E091C',
    cardBg: 'rgba(19, 14, 38, 0.75)',
    glassBg: 'rgba(23, 17, 43, 0.55)',
    glassBorder: 'rgba(139, 92, 246, 0.22)',
    elevatedCard: 'rgba(30, 22, 56, 0.85)',
    primaryAccent: '#8B5CF6',
    electricBlue: '#38BDF8',
    cyanAccent: '#06B6D4',
    softPurple: '#C4B5FD',
    mainText: '#F8FAFC',
    secondaryText: '#94A3B8',
    border: 'rgba(255, 255, 255, 0.08)',
    badgeBg: 'rgba(139, 92, 246, 0.16)',
    blueBadgeBg: 'rgba(56, 189, 248, 0.16)',
    success: '#10B981',
    successBg: 'rgba(16, 185, 129, 0.14)',
    warning: '#F59E0B',
    warningBg: 'rgba(245, 158, 11, 0.14)',
    danger: '#F43F5E',
    dangerBg: 'rgba(244, 63, 94, 0.14)',
    shadow: '0 20px 40px -15px rgba(0, 0, 0, 0.7)',
    glowShadow: '0 0 35px -5px rgba(139, 92, 246, 0.35)',
  },
  light: {
    mainBg: '#F8FAFC',
    secondaryBg: '#FFFFFF',
    cardBg: 'rgba(255, 255, 255, 0.85)',
    glassBg: 'rgba(255, 255, 255, 0.75)',
    glassBorder: 'rgba(139, 92, 246, 0.18)',
    elevatedCard: '#FFFFFF',
    primaryAccent: '#7C3AED',
    electricBlue: '#0284C7',
    cyanAccent: '#0891B2',
    softPurple: '#6D28D9',
    mainText: '#0F172A',
    secondaryText: '#64748B',
    border: 'rgba(226, 232, 240, 0.85)',
    badgeBg: 'rgba(124, 58, 237, 0.10)',
    blueBadgeBg: 'rgba(2, 132, 199, 0.10)',
    success: '#059669',
    successBg: 'rgba(5, 150, 105, 0.10)',
    warning: '#D97706',
    warningBg: 'rgba(217, 119, 6, 0.10)',
    danger: '#E11D48',
    dangerBg: 'rgba(225, 29, 72, 0.10)',
    shadow: '0 10px 30px -10px rgba(15, 23, 42, 0.08)',
    glowShadow: '0 0 25px -5px rgba(124, 58, 237, 0.18)',
  },
};

export const ROLES_METADATA: Record<string, { label: string; suite: 'governance' | 'platform'; summary: string; capabilities: string[] }> = {
  security_admin: {
    label: 'Security Admin',
    suite: 'governance',
    summary: 'Authors zero-trust policies, configures SIEM alerts, inspects Envoy xDS rules, and triggers emergency rollbacks.',
    capabilities: ['Author & Submit Drafts', 'Configure SIEM Webhooks', 'Trigger Emergency Rollback', 'Cannot Self-Approve Policies'],
  },
  policy_approver: {
    label: 'Policy Approver',
    suite: 'governance',
    summary: 'Four-Eyes Separation-of-Duties gatekeeper. Reviews Envoy xDS diffs and executes formal cryptographic approvals or rejections.',
    capabilities: ['Inspect Envoy xDS Diffs', 'Cryptographic Sign & Deploy', 'Reject with Audit Reason', 'Cannot Author Draft Policies'],
  },
  auditor: {
    label: 'Auditor',
    suite: 'governance',
    summary: 'Read-only compliance officer. Verifies SHA-256 hash-linked audit chains and exports signed SOC2/ISO compliance bundles.',
    capabilities: ['Read-Only Telemetry & Policies', 'Verify SHA-256 Chain Proofs', 'Export Signed JSON / CSV', 'Zero Mutation Privileges'],
  },
  org_owner: {
    label: 'Org Owner',
    suite: 'platform',
    summary: 'Complete tenant sovereignty. Manages subscription, org settings, ownership transfers, and is safeguarded by Last Owner Protection.',
    capabilities: ['Full Tenant Sovereignty', 'Transfer / Delete Organization', 'Protected by Last Owner Rule', 'Manage All Team Roles'],
  },
  org_admin: {
    label: 'Org Admin',
    suite: 'platform',
    summary: 'Day-to-day team administration. Issues 7-day expiring cryptographic invitations, assigns RBAC roles, and offboards members.',
    capabilities: ['Issue 7-Day Invite Tokens', 'Assign & Revoke Member Roles', 'Offboard Inactive Users', 'Cannot Delete Tenant'],
  },
  platform_admin: {
    label: 'Platform Admin',
    suite: 'platform',
    summary: 'Infrastructure operator. Configures RFC 1123 trust domains, monitors /healthz & /readyz probes, and onboards SPIFFE workloads.',
    capabilities: ['Provision Environments', 'Validate RFC 1123 Domains', 'Onboard SPIFFE Workloads', 'Monitor DB & Probe Health'],
  },
};
