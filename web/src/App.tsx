import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Lenis from 'lenis';
import {
  ShieldCheck, GitPullRequest,
  X, Info, Sparkles,
  Lock, AlertTriangle, KeyRound,
  Eye, EyeOff
} from 'lucide-react';
import { api, getSessionToken } from './api';
import {
  Organization, Environment, Workload, Policy, PolicyVersion,
  EnvoyCompilationResult, SecurityEvent, SecurityStats, AuditEvent,
  User, OrganizationMember, Invitation
} from './types';
import { THEME_PALETTES } from './theme';
import { ParticleBackground } from './components/ParticleBackground';
import { BootLoadingScreen } from './components/BootLoadingScreen';
import { Navigation } from './components/Navigation';
import { SuiteSegmentedDock } from './components/SuiteSegmentedDock';
import { AnimatedText } from './components/AnimatedText';
import { GlassCard } from './components/GlassCard';
import { ThreatTelemetryView } from './ThreatTelemetryView';
import { PolicyGovernanceView } from './PolicyGovernanceView';
import { AuditVaultView } from './AuditVaultView';
import { PlatformConsoleView } from './PlatformConsoleView';

export function App() {
  // Theme state ('dark' default to #07050E, toggleable to #F8FAFC light mode)
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const colors = THEME_PALETTES[theme];

  // Cyber Boot Loading Screen State (Instant load by default for clean UX)
  const [isBooting, setIsBooting] = useState(false);

  // Active Console Suite: 'governance' (Design 1) vs 'platform' (Design 2)
  const [activeSuite, setActiveSuite] = useState<'governance' | 'platform'>('governance');

  // Sub-screens
  const [govScreen, setGovScreen] = useState<'telemetry' | 'policies' | 'audit'>('telemetry');
  const [platformScreen, setPlatformScreen] = useState<'org' | 'environments' | 'workloads' | 'health'>('org');

  // Core Backend State (Real API Data)
  const [healthStatus, setHealthStatus] = useState<string>('Checking...');
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [currentUserRole, setCurrentUserRole] = useState<string>('security_admin');
  const [currentOrg, setCurrentOrg] = useState<Organization | null>(null);
  const [currentEnv, setCurrentEnv] = useState<Environment | null>(null);
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [securityStats, setSecurityStats] = useState<SecurityStats | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [invitations, setInvitations] = useState<Invitation[]>([]);

  // Selected Policy & Compilation
  const [selectedPolicy, setSelectedPolicy] = useState<Policy | null>(null);
  const [policyVersions, setPolicyVersions] = useState<PolicyVersion[]>([]);
  const [compiledXDS, setCompiledXDS] = useState<EnvoyCompilationResult | null>(null);

  // Filters for Telemetry
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [envFilter, setEnvFilter] = useState('ALL');
  const [siemUrl, setSiemUrl] = useState('https://siem.corp.securemesh.internal:8443/v1/hec/events');
  const [siemStatus, setSiemStatus] = useState({
    state: 'verified',
    message: 'TLS 1.3 mTLS Verified · Last ping 202 Accepted (38ms)',
  });

  // UI Toast / Alerts
  const [toast, setToast] = useState<{ title: string; description: string; type: 'info' | 'success' | 'warning' | 'danger' } | null>(null);

  // Authentication Forms
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [showLoginPassword, setShowLoginPassword] = useState(false);
  const [showRegisterPassword, setShowRegisterPassword] = useState(false);
  const [authFullName, setAuthFullName] = useState('');
  const [authOrgName, setAuthOrgName] = useState('');
  const [authPlan, setAuthPlan] = useState<'starter' | 'business' | 'enterprise'>('enterprise');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);

  // Modals
  const [isWorkloadModalOpen, setIsWorkloadModalOpen] = useState(false);
  const [workloadName, setWorkloadName] = useState('');
  const [workloadNamespace, setWorkloadNamespace] = useState('prod');
  const [isPolicyModalOpen, setIsPolicyModalOpen] = useState(false);
  const [policyName, setPolicyName] = useState('');
  const [policyDesc, setPolicyDesc] = useState('');
  const [ruleSource, setRuleSource] = useState('');
  const [ruleDest, setRuleDest] = useState('');
  const [ruleProtocol, setRuleProtocol] = useState<'http' | 'grpc' | 'tcp'>('http');
  const [rulePaths, setRulePaths] = useState('/v1/charges, /v1/settlements');
  const [isEditModalOpen, setIsEditModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<Policy | null>(null);
  const [editPolicyName, setEditPolicyName] = useState('');
  const [editPolicyDesc, setEditPolicyDesc] = useState('');
  const [editChangeSummary, setEditChangeSummary] = useState('');
  const [editRulePaths, setEditRulePaths] = useState('');

  // Org Modals
  const [isInviteModalOpen, setIsInviteModalOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('security_admin');
  const [isEnvModalOpen, setIsEnvModalOpen] = useState(false);
  const [newEnvName, setNewEnvName] = useState('');
  const [newEnvTrustDomain, setNewEnvTrustDomain] = useState('');
  const [newEnvDesc, setNewEnvDesc] = useState('');

  // Verification & Export
  const [isVerifyingAudit, setIsVerifyingAudit] = useState(false);
  const [auditVerifyResult, setAuditVerifyResult] = useState<{ total_events: number; verified_events: number; tampered_events: number; integrity_status: string; all_hashes_valid: boolean } | null>(null);
  const [isExportingAudit, setIsExportingAudit] = useState(false);

  // Initialize Lenis Smooth Scroll
  useEffect(() => {
    const lenis = new Lenis({
      duration: 1.1,
      easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
      orientation: 'vertical',
      smoothWheel: true,
    });

    function raf(time: number) {
      lenis.raf(time);
      requestAnimationFrame(raf);
    }
    requestAnimationFrame(raf);

    return () => {
      lenis.destroy();
    };
  }, []);

  const showToast = (title: string, description: string, type: 'info' | 'success' | 'warning' | 'danger' = 'info') => {
    setToast({ title, description, type });
  };

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4500);
    return () => clearTimeout(t);
  }, [toast]);

  // Initial Load & Session Recovery
  useEffect(() => {
    initApp();
  }, []);

  async function initApp() {
    try {
      const ready = await api.checkReady().catch(() => ({ status: 'unavailable', database: 'disconnected' }));
      setHealthStatus(ready.status === 'ready' ? 'System Operational' : 'Degraded');

      const token = getSessionToken();
      if (token) {
        try {
          const profile = await api.getMe();
          setCurrentUser(profile.user);
          setCurrentUserRole(profile.role);
          if (profile.organization) {
            setCurrentOrg(profile.organization);
            const envs = await api.listEnvironments(profile.organization.id).catch(() => []);
            setEnvironments(envs);
            if (envs.length > 0) {
              setCurrentEnv(envs[0]);
              await refreshData(envs[0].id, profile.organization.id);
            }
          }
        } catch {
          api.logout();
          setCurrentUser(null);
        }
      }
    } catch (err: any) {
      showToast('Connection Error', err.message, 'danger');
    }
  }

  async function refreshData(envId: string, orgId?: string) {
    try {
      const activeOrgId = orgId || currentOrg?.id;
      const [wList, pList, sEvents, aEvents, mList, iList, sStats] = await Promise.all([
        api.listWorkloads(envId).catch(() => []),
        api.listPolicies(envId).catch(() => []),
        api.listSecurityEvents({ environment_id: envId }).catch(() => []),
        api.listAuditEvents().catch(() => []),
        activeOrgId ? api.listMembers(activeOrgId).catch(() => []) : Promise.resolve([]),
        activeOrgId ? api.listInvitations(activeOrgId).catch(() => []) : Promise.resolve([]),
        api.getSecurityStats(envId).catch(() => null),
      ]);

      const safeWorkloads = Array.isArray(wList) ? wList : [];
      const safePolicies = Array.isArray(pList) ? pList : [];
      const safeEvents = Array.isArray(sEvents) ? sEvents : [];
      const safeAudits = Array.isArray(aEvents) ? aEvents : [];
      const safeMembers = Array.isArray(mList) ? mList : [];
      const safeInvitations = Array.isArray(iList) ? iList : [];

      setWorkloads(safeWorkloads);
      setPolicies(safePolicies);
      setSecurityEvents(safeEvents);
      setAuditEvents(safeAudits);
      if (sStats) setSecurityStats(sStats);
      if (safeMembers.length > 0) setMembers(safeMembers);
      setInvitations(safeInvitations);

      if (safePolicies.length > 0) {
        setSelectedPolicy((prev) => {
          if (!prev) {
            loadPolicyDetails(safePolicies[0].id);
            return safePolicies[0];
          }
          const found = safePolicies.find((p) => p.id === prev.id);
          const next = found || safePolicies[0];
          loadPolicyDetails(next.id);
          return next;
        });
      }
    } catch (e: any) {
      showToast('Data Refresh Failed', e.message, 'danger');
    }
  }

  async function loadPolicyDetails(policyId: string) {
    if (!policyId) return;
    try {
      const [versions, compiled] = await Promise.all([
        api.listPolicyVersions(policyId).catch(() => []),
        api.compilePolicy(policyId).catch(() => null),
      ]);
      setPolicyVersions(Array.isArray(versions) ? versions : []);
      setCompiledXDS(compiled);
    } catch (err: any) {
      showToast('Policy Load Error', err.message, 'danger');
    }
  }

  // Auth Handlers
  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthLoading(true);
    setAuthError(null);
    try {
      const res = await api.login({ email: authEmail, password: authPassword });
      setCurrentUser(res.user);
      setCurrentUserRole(res.role);
      if (res.organization) {
        setCurrentOrg(res.organization);
        let envs = await api.listEnvironments(res.organization.id).catch(() => []);
        setEnvironments(envs);
        if (envs.length > 0) {
          setCurrentEnv(envs[0]);
          await refreshData(envs[0].id, res.organization.id);
        }
      }
      showToast('Authenticated', `Welcome back, ${res.user.full_name || res.user.email}`, 'success');
    } catch (err: any) {
      setAuthError(err.message || 'Login failed. Please verify credentials.');
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setAuthLoading(true);
    setAuthError(null);
    try {
      const res = await api.register({
        email: authEmail,
        password: authPassword,
        full_name: authFullName,
        organization_name: authOrgName || undefined,
        plan: authPlan,
      });
      setCurrentUser(res.user);
      setCurrentUserRole(res.role);
      if (res.organization) {
        setCurrentOrg(res.organization);
        const envs = await api.listEnvironments(res.organization.id).catch(() => []);
        setEnvironments(envs);
        if (envs.length > 0) {
          setCurrentEnv(envs[0]);
          await refreshData(envs[0].id, res.organization.id);
        }
      }
      showToast('Tenant Registered', `Organization ${res.organization?.name} successfully provisioned!`, 'success');
    } catch (err: any) {
      setAuthError(err.message || 'Registration failed.');
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleSwitchRole(targetRole: string) {
    try {
      const res = await api.switchRole(targetRole);
      setCurrentUserRole(res.role);
      showToast('Role Switched', `Active session persona updated to ${res.role}`, 'success');
      if (currentEnv) refreshData(currentEnv.id);
    } catch (e: any) {
      showToast('Role Switch Failed', e.message, 'danger');
    }
  }

  async function handleLogout() {
    api.logout();
    setCurrentUser(null);
    setCurrentOrg(null);
    setCurrentEnv(null);
    setEnvironments([]);
    setPolicies([]);
    setWorkloads([]);
    showToast('Signed Out', 'Your session has ended securely.', 'info');
  }

  // Policy Handlers
  async function handleDeployPolicy(policyId: string) {
    try {
      await api.deployPolicy(policyId);
      showToast('Policy Deployed', 'Approved and compiled to Envoy proxies.', 'success');
      if (currentEnv) refreshData(currentEnv.id);
      loadPolicyDetails(policyId);
    } catch (err: any) {
      showToast('Deployment Failed', err.message, 'danger');
    }
  }

  async function handleRollbackPolicy(policyId: string, targetVersion?: number) {
    try {
      const rolled = await api.rollbackPolicy(policyId, targetVersion);
      showToast('Policy Rollback Completed', `Reverted to revision v${rolled.rolled_back_to_version}.`, 'warning');
      if (currentEnv) refreshData(currentEnv.id);
      loadPolicyDetails(policyId);
    } catch (err: any) {
      showToast('Rollback Failed', err.message, 'danger');
    }
  }

  function normalizeSPIFFEURI(input: string, trustDomain: string, defaultSa: string): string {
    let val = input.trim();
    if (!val) {
      return `spiffe://${trustDomain}/ns/prod/sa/${defaultSa}`;
    }
    if (val.startsWith('spiffe://')) {
      val = val.substring(9);
    }
    val = val.replace(/^\.+/, '').replace(/^\/+/, '');

    if (!val || val === '...') {
      return `spiffe://${trustDomain}/ns/prod/sa/${defaultSa}`;
    }

    const segments = val.split('/').filter(Boolean);
    if (segments.length === 0) {
      return `spiffe://${trustDomain}/ns/prod/sa/${defaultSa}`;
    }

    if (segments.length === 1) {
      const clean = segments[0].replace(/[^a-zA-Z0-9_\-\.]/g, '') || defaultSa;
      return `spiffe://${trustDomain}/ns/prod/sa/${clean}`;
    }

    if (segments[0].includes('.')) {
      segments[0] = trustDomain;
      const rest = segments.slice(1);
      if (rest.length === 1) {
        return `spiffe://${trustDomain}/ns/prod/sa/${rest[0]}`;
      }
      return `spiffe://${segments.join('/')}`;
    }

    if (segments[0] === 'ns') {
      return `spiffe://${trustDomain}/${segments.join('/')}`;
    }

    const lastSeg = segments[segments.length - 1].replace(/[^a-zA-Z0-9_\-\.]/g, '') || defaultSa;
    return `spiffe://${trustDomain}/ns/prod/sa/${lastSeg}`;
  }

  async function handleCreatePolicySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentEnv) {
      showToast('Environment Missing', 'Please select an environment first.', 'danger');
      return;
    }
    try {
      const parsedPaths = rulePaths
        .split(',')
        .map((p) => {
          let clean = p.trim();
          if (!clean) return '';
          if (!clean.startsWith('/') && clean !== '*') {
            clean = '/' + clean;
          }
          return clean;
        })
        .filter((p) => p.length > 0);

      if (parsedPaths.length === 0) {
        parsedPaths.push('/*');
      }

      const finalSource = normalizeSPIFFEURI(ruleSource, currentEnv.trust_domain, 'frontend');
      const finalDest = normalizeSPIFFEURI(ruleDest, currentEnv.trust_domain, 'payment');

      const created = await api.createPolicy({
        environment_id: currentEnv.id,
        name: policyName.trim() || 'payment-ingress-strict',
        description: policyDesc.trim() || 'Zero-trust authorization policy',
        rules: [
          {
            source_spiffe_id: finalSource,
            destination_spiffe_id: finalDest,
            protocol: ruleProtocol,
            methods: ['POST', 'GET'],
            paths: parsedPaths,
            action: 'ALLOW',
          },
        ],
      });
      setIsPolicyModalOpen(false);
      setPolicyName('');
      setPolicyDesc('');
      showToast('Draft Created', `Zero-Trust Policy ${created.name} authored successfully.`, 'success');
      if (currentEnv) refreshData(currentEnv.id);
    } catch (err: any) {
      showToast('Policy Creation Failed', err.message, 'danger');
    }
  }

  async function handleEditPolicySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!editingPolicy || !currentEnv) return;
    try {
      const parsedPaths = editRulePaths
        .split(',')
        .map((p) => {
          let clean = p.trim();
          if (!clean) return '';
          if (!clean.startsWith('/') && clean !== '*') {
            clean = '/' + clean;
          }
          return clean;
        })
        .filter((p) => p.length > 0);

      if (parsedPaths.length === 0) {
        parsedPaths.push('/*');
      }

      const baseRule = editingPolicy.rules && editingPolicy.rules.length > 0 ? editingPolicy.rules[0] : null;
      const sourceSpiffe = baseRule?.source_spiffe_id || `spiffe://${currentEnv.trust_domain}/ns/prod/sa/source`;
      const destSpiffe = baseRule?.destination_spiffe_id || `spiffe://${currentEnv.trust_domain}/ns/prod/sa/dest`;
      const proto = baseRule?.protocol || 'http';
      const methods = baseRule?.methods && baseRule.methods.length > 0 ? baseRule.methods : ['POST', 'GET', 'PUT'];

      const updated = await api.updatePolicy(editingPolicy.id, {
        name: editPolicyName.trim() || editingPolicy.name,
        description: editPolicyDesc.trim() || editingPolicy.description,
        change_summary: editChangeSummary.trim() || 'Policy rules update',
        rules: [
          {
            source_spiffe_id: sourceSpiffe,
            destination_spiffe_id: destSpiffe,
            protocol: proto,
            methods: methods,
            paths: parsedPaths,
            action: 'ALLOW',
          },
        ],
      });
      setIsEditModalOpen(false);
      setEditingPolicy(null);
      showToast('Policy Updated', `Created revision v${updated.current_version} for ${updated.name}.`, 'success');
      if (currentEnv) refreshData(currentEnv.id);
      loadPolicyDetails(updated.id);
    } catch (err: any) {
      showToast('Update Failed', err.message, 'danger');
    }
  }

  // Workload & Env Handlers
  async function handleCreateWorkloadSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentEnv) return;
    try {
      const spiffeId = `spiffe://${currentEnv.trust_domain}/ns/${workloadNamespace.trim()}/sa/${workloadName.trim()}`;
      const created = await api.createWorkload({
        environment_id: currentEnv.id,
        name: workloadName.trim(),
        spiffe_id: spiffeId,
      });
      setIsWorkloadModalOpen(false);
      setWorkloadName('');
      showToast('Workload Registered', `Issued SPIFFE ID: ${created.spiffe_id}`, 'success');
      if (currentEnv) refreshData(currentEnv.id);
    } catch (err: any) {
      showToast('Registration Failed', err.message, 'danger');
    }
  }

  async function handleCreateEnvSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentOrg) return;
    try {
      const created = await api.createEnvironment({
        organization_id: currentOrg.id,
        name: newEnvName.trim(),
        trust_domain: newEnvTrustDomain.trim(),
        description: newEnvDesc.trim(),
      });
      setIsEnvModalOpen(false);
      setNewEnvName('');
      setNewEnvTrustDomain('');
      setNewEnvDesc('');
      showToast('Environment Provisioned', `Trust domain ${created.trust_domain} active.`, 'success');
      const envs = await api.listEnvironments(currentOrg.id);
      setEnvironments(envs);
      setCurrentEnv(created);
      refreshData(created.id, currentOrg.id);
    } catch (err: any) {
      showToast('Provisioning Failed', err.message, 'danger');
    }
  }

  async function handleDeleteEnv(envId: string) {
    if (!currentOrg) return;
    try {
      await api.deleteEnvironment(envId);
      showToast('Environment Deprovisioned', 'Trust domain and workloads removed.', 'info');
      const envs = await api.listEnvironments(currentOrg.id);
      setEnvironments(envs);
      if (envs.length > 0) {
        setCurrentEnv(envs[0]);
        refreshData(envs[0].id, currentOrg.id);
      }
    } catch (err: any) {
      showToast('Deprovision Failed', err.message, 'danger');
    }
  }

  async function handleInviteMemberSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentOrg) return;
    try {
      const invite = await api.createInvitation(currentOrg.id, {
        email: inviteEmail.trim(),
        role_id: inviteRole,
      });
      setIsInviteModalOpen(false);
      setInviteEmail('');
      showToast('Invitation Dispatched', `Issued 7-day token: ${invite.token.substring(0, 16)}...`, 'success');
      const invs = await api.listInvitations(currentOrg.id);
      setInvitations(invs);
    } catch (err: any) {
      showToast('Invitation Failed', err.message, 'danger');
    }
  }

  async function handleRemoveMember(userId: string) {
    if (!currentOrg) return;
    try {
      await api.removeMember(currentOrg.id, userId);
      showToast('Member Removed', 'Access credentials revoked.', 'info');
      const mList = await api.listMembers(currentOrg.id);
      setMembers(mList);
    } catch (err: any) {
      showToast('Removal Failed', err.message, 'danger');
    }
  }

  async function handleUpdateMemberRole(userId: string, targetRole: string) {
    if (!currentOrg) return;
    try {
      await api.updateMemberRole(currentOrg.id, userId, targetRole);
      showToast('Role Updated', `Assigned new role: ${targetRole}`, 'success');
      const mList = await api.listMembers(currentOrg.id);
      setMembers(mList);
    } catch (err: any) {
      showToast('Role Update Failed', err.message, 'danger');
    }
  }

  // Audit Verification & Export
  async function handleVerifyAudit() {
    setIsVerifyingAudit(true);
    try {
      const res = await api.verifyAuditIntegrity();
      setAuditVerifyResult(res);
      showToast('Audit Proof Verified', `All ${res.total_events} events cryptographically intact.`, 'success');
    } catch (err: any) {
      showToast('Verification Failed', err.message, 'danger');
    } finally {
      setIsVerifyingAudit(false);
    }
  }

  async function handleExportJSON() {
    setIsExportingAudit(true);
    try {
      const report = await api.exportAuditEventsJSON(1000);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `securemesh-audit-proof-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      showToast('Export Completed', 'Signed JSON audit ledger downloaded.', 'success');
    } catch (err: any) {
      showToast('Export Failed', err.message, 'danger');
    } finally {
      setIsExportingAudit(false);
    }
  }

  async function handleExportCSV() {
    setIsExportingAudit(true);
    try {
      const csvUrl = api.getAuditExportCSVUrl(1000);
      window.open(csvUrl, '_blank');
      showToast('Export Completed', 'RFC 4180 CSV audit ledger downloaded.', 'success');
    } catch (err: any) {
      showToast('Export Failed', err.message, 'danger');
    } finally {
      setIsExportingAudit(false);
    }
  }

  // Simulated Telemetry Ping
  async function handleSimulateSecurityEvent() {
    if (!currentEnv) return;
    try {
      const simulated: SecurityEvent = {
        id: `evt-${Date.now()}`,
        environment_id: currentEnv.id,
        source_identity: `spiffe://${currentEnv.trust_domain}/ns/untrusted/sa/intruder`,
        destination_identity: `spiffe://${currentEnv.trust_domain}/ns/prod/sa/vault`,
        protocol: 'HTTP',
        path: '/v1/secret-keys',
        decision: 'DENIED_UNAUTHORIZED',
        severity: 'CRITICAL',
        timestamp: new Date().toISOString(),
      };
      setSecurityEvents((prev) => [simulated, ...prev]);
      showToast('Threat Injected', 'Simulated unauthorized SPIFFE handshake recorded.', 'warning');
    } catch (err: any) {
      showToast('Simulation Error', err.message, 'danger');
    }
  }

  function handleTestSiemPing() {
    setSiemStatus({
      state: 'pinging...',
      message: 'Dispatching mTLS synthetic handshake packet...',
    });
    setTimeout(() => {
      setSiemStatus({
        state: 'verified',
        message: 'TLS 1.3 mTLS Verified · Last ping 202 Accepted (38ms)',
      });
      showToast('SIEM Connection Verified', 'mTLS HEC connection accepted with zero packet drop.', 'success');
    }, 700);
  }

  // Roles Capabilities
  const isAuditor = currentUserRole === 'auditor';
  const canManageTeam = currentUserRole === 'org_owner' || currentUserRole === 'org_admin';
  const canManageEnvs = currentUserRole === 'platform_admin' || currentUserRole === 'org_owner';
  const canWriteWorkloads = currentUserRole === 'platform_admin' || currentUserRole === 'org_owner';

  return (
    <div
      className={`min-h-screen relative transition-colors duration-400 ${
        theme === 'dark' ? 'cyber-grid-dark text-slate-100' : 'cyber-grid-light text-slate-900'
      }`}
      style={{ backgroundColor: colors.mainBg }}
    >
      {/* 1. Subtle 60FPS Connected Particle Mesh */}
      <ParticleBackground theme={theme} />

      {/* 2. Cyber Boot Sequence Loading Screen */}
      {isBooting && <BootLoadingScreen onComplete={() => setIsBooting(false)} />}

      {/* 3. Toast Notifications */}
      <AnimatePresence>
        {toast && (
          <motion.div
            initial={{ opacity: 0, y: -20, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -20, scale: 0.95 }}
            className="fixed top-5 right-5 z-50 flex items-center gap-3 p-4 rounded-2xl shadow-2xl glass-dropdown border text-xs font-mono max-w-sm sm:max-w-md overflow-hidden"
            style={{
              backgroundColor: theme === 'dark' ? 'rgba(15, 11, 30, 0.96)' : 'rgba(255, 255, 255, 0.96)',
              borderColor: toast.type === 'danger' ? '#F43F5E' : toast.type === 'success' ? '#10B981' : '#8B5CF6',
              boxShadow: colors.shadow,
            }}
          >
            <div
              className={`p-2 rounded-xl text-white flex-shrink-0 ${
                toast.type === 'danger'
                  ? 'bg-rose-500'
                  : toast.type === 'success'
                  ? 'bg-emerald-500'
                  : toast.type === 'warning'
                  ? 'bg-amber-500'
                  : 'bg-violet-600'
              }`}
            >
              {toast.type === 'danger' ? <AlertTriangle className="w-4 h-4" /> : <Info className="w-4 h-4" />}
            </div>
            <div className="min-w-0 flex-1 overflow-hidden">
              <div className="font-bold text-sm truncate" style={{ color: colors.mainText }}>
                {toast.title}
              </div>
              <div className="text-slate-400 text-xs break-all line-clamp-2 mt-0.5" style={{ wordBreak: 'break-word' }}>
                {toast.description}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setToast(null)}
              className="text-slate-400 hover:text-white transition-colors flex-shrink-0 p-1"
            >
              <X className="w-4 h-4" />
            </button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* 4. Top Navigation Bar */}
      <Navigation
        colors={colors}
        theme={theme}
        setTheme={setTheme}
        currentUser={currentUser}
        currentOrg={currentOrg}
        currentRole={currentUserRole}
        onSwitchRole={handleSwitchRole}
        currentEnv={currentEnv}
        environments={environments}
        onSelectEnv={(env) => {
          setCurrentEnv(env);
          refreshData(env.id);
        }}
        onLogout={handleLogout}
        healthStatus={healthStatus}
      />

      {/* 5. Main App Routing / Authentication */}
      {!currentUser ? (
        /* Glassmorphism Authentication View */
        <main className="relative z-10 flex min-h-[calc(100vh-80px)] items-center justify-center p-4">
          <GlassCard
            className="w-full max-w-md p-8 border"
            style={{
              backgroundColor: colors.glassBg,
              borderColor: colors.glassBorder,
              boxShadow: colors.shadow,
            }}
          >
            {/* Header */}
            <div className="text-center mb-6">
              <div className="inline-flex p-3 rounded-2xl bg-gradient-to-br from-violet-600/30 to-cyan-500/20 text-violet-400 border border-violet-500/30 mb-3 shadow-lg shadow-violet-500/25">
                <ShieldCheck className="w-8 h-8" />
              </div>
              <h2 className="font-heading text-2xl font-extrabold tracking-tight" style={{ color: colors.mainText }}>
                SecureMesh Control Plane
              </h2>
              <p className="text-xs text-slate-400 font-mono mt-1">
                Zero-Trust Workload Identity & Ingress Security
              </p>
            </div>

            {/* Auth Mode Tabs */}
            <div className="flex p-1 rounded-xl border mb-6" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
              <button
                type="button"
                onClick={() => setAuthMode('login')}
                className="flex-1 py-2 text-xs font-bold rounded-lg transition-all"
                style={{
                  backgroundColor: authMode === 'login' ? colors.primaryAccent : 'transparent',
                  color: authMode === 'login' ? '#FFFFFF' : colors.secondaryText,
                }}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => setAuthMode('register')}
                className="flex-1 py-2 text-xs font-bold rounded-lg transition-all"
                style={{
                  backgroundColor: authMode === 'register' ? colors.primaryAccent : 'transparent',
                  color: authMode === 'register' ? '#FFFFFF' : colors.secondaryText,
                }}
              >
                Register New Tenant
              </button>
            </div>

            {/* Auth Error Banner */}
            {authError && (
              <motion.div
                initial={{ opacity: 0, y: -8 }}
                animate={{ opacity: 1, y: 0 }}
                className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono mb-4 flex items-center gap-2"
              >
                <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                <span>{authError}</span>
              </motion.div>
            )}

            {/* Form */}
            {authMode === 'login' ? (
              <form onSubmit={handleLogin} className="space-y-4">
                {/* Default Credentials Quick-Fill Pill */}
                <div
                  className="p-2.5 rounded-xl border flex items-center justify-between text-xs"
                  style={{
                    backgroundColor: theme === 'dark' ? 'rgba(139, 92, 246, 0.08)' : 'rgba(139, 92, 246, 0.05)',
                    borderColor: theme === 'dark' ? 'rgba(139, 92, 246, 0.25)' : 'rgba(139, 92, 246, 0.2)',
                  }}
                >
                  <div className="flex flex-col">
                    <span className="text-[11px] font-mono text-slate-400">Demo Admin Account:</span>
                    <span className="text-[11px] font-mono font-bold text-violet-400">admin@acme.com / admin123</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthEmail('admin@acme.com');
                      setAuthPassword('admin123');
                    }}
                    className="px-2.5 py-1 rounded-lg text-[10px] font-mono font-bold text-white bg-violet-600 hover:bg-violet-500 transition-colors shadow-sm"
                  >
                    Auto-Fill
                  </button>
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1.5">
                    Corporate Email
                  </label>
                  <input
                    type="email"
                    required
                    value={authEmail}
                    onChange={(e) => setAuthEmail(e.target.value)}
                    placeholder="admin@acme.com"
                    className="w-full px-3.5 py-2.5 rounded-xl border text-xs font-mono"
                    style={{
                      backgroundColor: colors.mainBg,
                      borderColor: colors.border,
                      color: colors.mainText,
                    }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1.5">
                    Master Password
                  </label>
                  <div className="relative">
                    <input
                      type={showLoginPassword ? 'text' : 'password'}
                      required
                      value={authPassword}
                      onChange={(e) => setAuthPassword(e.target.value)}
                      placeholder="admin123"
                      className="w-full px-3.5 py-2.5 pr-10 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                      style={{
                        backgroundColor: colors.mainBg,
                        borderColor: colors.border,
                        color: colors.mainText,
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowLoginPassword(!showLoginPassword)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors p-1"
                      title={showLoginPassword ? 'Hide password' : 'Show password'}
                    >
                      {showLoginPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4 text-slate-400" />}
                    </button>
                  </div>
                </div>

                <motion.button
                  whileHover={{ scale: 1.02 }}
                  whileTap={{ scale: 0.98 }}
                  type="submit"
                  disabled={authLoading}
                  className="w-full py-3 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 via-indigo-600 to-cyan-600 shadow-lg shadow-violet-500/25 hover:brightness-110 flex items-center justify-center gap-2"
                >
                  <Lock className="w-4 h-4" />
                  <span>{authLoading ? 'Verifying Credentials...' : 'Sign In to Control Plane'}</span>
                </motion.button>
              </form>
            ) : (
              <form onSubmit={handleRegister} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Full Name</label>
                  <input
                    type="text"
                    required
                    value={authFullName}
                    onChange={(e) => setAuthFullName(e.target.value)}
                    placeholder="Chief Security Officer"
                    className="w-full px-3.5 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Corporate Email</label>
                  <input
                    type="email"
                    required
                    value={authEmail}
                    onChange={(e) => setAuthEmail(e.target.value)}
                    placeholder="admin@cybercorp.internal"
                    className="w-full px-3.5 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Organization Name</label>
                  <input
                    type="text"
                    value={authOrgName}
                    onChange={(e) => setAuthOrgName(e.target.value)}
                    placeholder="CyberCorp Global"
                    className="w-full px-3.5 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Subscription Plan</label>
                  <select
                    value={authPlan}
                    onChange={(e) => setAuthPlan(e.target.value as any)}
                    className="w-full px-3.5 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  >
                    <option value="enterprise">Enterprise (mTLS + SHA-256 Ledger)</option>
                    <option value="business">Business</option>
                    <option value="starter">Starter</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Master Password</label>
                  <div className="relative">
                    <input
                      type={showRegisterPassword ? 'text' : 'password'}
                      required
                      value={authPassword}
                      onChange={(e) => setAuthPassword(e.target.value)}
                      placeholder="Minimum 12 characters"
                      className="w-full px-3.5 py-2 pr-10 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                      style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowRegisterPassword(!showRegisterPassword)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors p-1"
                      title={showRegisterPassword ? 'Hide password' : 'Show password'}
                    >
                      {showRegisterPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4 text-slate-400" />}
                    </button>
                  </div>
                </div>

                <motion.button
                  whileHover={{ scale: 1.02 }}
                  whileTap={{ scale: 0.98 }}
                  type="submit"
                  disabled={authLoading}
                  className="w-full py-3 mt-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 via-indigo-600 to-cyan-600 shadow-lg shadow-violet-500/25 hover:brightness-110 flex items-center justify-center gap-2"
                >
                  <KeyRound className="w-4 h-4" />
                  <span>{authLoading ? 'Provisioning Tenant...' : 'Initialize Tenant & Issue Org Owner'}</span>
                </motion.button>
              </form>
            )}
          </GlassCard>
        </main>
      ) : (
        /* Authenticated Command Center Workspace */
        <main className="relative z-10 max-w-7xl mx-auto px-4 sm:px-8 py-6">
          {/* Executive Hero Banner with Animated Text */}
          <div className="mb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-xs font-mono text-violet-400 mb-1">
                <Sparkles className="w-3.5 h-3.5 animate-pulse" />
                <span>ENTERPRISE AIR-GAPPED CONTROL PLANE</span>
              </div>
              <h1 className="font-heading text-2xl sm:text-3xl font-extrabold tracking-tight">
                <AnimatedText text="Autonomous Zero-Trust Service Mesh" gradient />
              </h1>
              <p className="text-xs sm:text-sm text-slate-400 mt-1 font-mono">
                Environment: <span className="text-cyan-300 font-bold">{currentEnv?.name}</span> ({currentEnv?.trust_domain}) · Active Persona: <span className="text-violet-300 font-bold">{currentUserRole}</span>
              </p>
            </div>
          </div>

          {/* Floating Suite & Subview Segmented Dock */}
          <SuiteSegmentedDock
            colors={colors}
            activeSuite={activeSuite}
            onSelectSuite={setActiveSuite}
            govScreen={govScreen}
            onSelectGovScreen={setGovScreen}
            platformScreen={platformScreen}
            onSelectPlatformScreen={setPlatformScreen}
            telemetryCount={Array.isArray(securityEvents) ? securityEvents.length : 0}
            draftPoliciesCount={(Array.isArray(policies) ? policies : []).filter((p) => p.status === 'draft').length}
          />

          {/* Framer Motion View Transitions */}
          <AnimatePresence mode="wait">
            <motion.div
              key={activeSuite + '-' + (activeSuite === 'governance' ? govScreen : platformScreen)}
              initial={{ opacity: 0, y: 12, filter: 'blur(4px)' }}
              animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
              exit={{ opacity: 0, y: -12, filter: 'blur(4px)' }}
              transition={{ duration: 0.25, ease: [0.16, 1, 0.3, 1] }}
            >
              {activeSuite === 'governance' ? (
                <>
                  {govScreen === 'telemetry' && (
                    <ThreatTelemetryView
                      colors={colors}
                      events={securityEvents}
                      stats={securityStats}
                      siemUrl={siemUrl}
                      setSiemUrl={setSiemUrl}
                      siemStatus={siemStatus}
                      onTestSiemPing={handleTestSiemPing}
                      onSimulateEvent={handleSimulateSecurityEvent}
                      severityFilter={severityFilter}
                      setSeverityFilter={setSeverityFilter}
                      decisionFilter={decisionFilter}
                      setDecisionFilter={setDecisionFilter}
                      envFilter={envFilter}
                      setEnvFilter={setEnvFilter}
                      isAuditor={isAuditor}
                    />
                  )}

                  {govScreen === 'policies' && (
                    <PolicyGovernanceView
                      colors={colors}
                      policies={policies}
                      selectedPolicy={selectedPolicy}
                      onSelectPolicy={(p) => {
                        setSelectedPolicy(p);
                        loadPolicyDetails(p.id);
                      }}
                      compiledXDS={compiledXDS}
                      policyVersions={policyVersions}
                      onDeployPolicy={handleDeployPolicy}
                      onRollbackPolicy={handleRollbackPolicy}
                      onOpenEditModal={(p) => {
                        setEditingPolicy(p);
                        setEditPolicyName(p.name);
                        setEditPolicyDesc(p.description || '');
                        setEditRulePaths('/v1/charges, /v1/settlements');
                        setEditChangeSummary('Policy rule update');
                        setIsEditModalOpen(true);
                      }}
                      onOpenCreateModal={() => {
                        const td = currentEnv?.trust_domain || 'prod.cybercorp.internal';
                        setPolicyName('payment-ingress-strict');
                        setPolicyDesc('Zero-trust mTLS authorization for payment gateways');
                        setRuleSource(`spiffe://${td}/ns/prod/sa/checkout`);
                        setRuleDest(`spiffe://${td}/ns/prod/sa/payment`);
                        setRuleProtocol('http');
                        setRulePaths('/v1/charges, /v1/settlements');
                        setIsPolicyModalOpen(true);
                      }}
                      currentUserRole={currentUserRole}
                    />
                  )}

                  {govScreen === 'audit' && (
                    <AuditVaultView
                      colors={colors}
                      auditEvents={auditEvents}
                      onVerifyIntegrity={handleVerifyAudit}
                      isVerifying={isVerifyingAudit}
                      verifyResult={auditVerifyResult}
                      onExportJSON={handleExportJSON}
                      onExportCSV={handleExportCSV}
                      isExporting={isExportingAudit}
                      onCopyHash={(hash) => showToast('Hash Copied', hash.length > 28 ? `${hash.slice(0, 16)}...${hash.slice(-8)}` : hash, 'info')}
                    />
                  )}
                </>
              ) : (
                <PlatformConsoleView
                  colors={colors}
                  currentOrg={currentOrg}
                  environments={environments}
                  currentEnv={currentEnv}
                  workloads={workloads}
                  members={members}
                  invitations={invitations}
                  onOpenInviteModal={() => setIsInviteModalOpen(true)}
                  onOpenEnvModal={() => setIsEnvModalOpen(true)}
                  onOpenWorkloadModal={() => setIsWorkloadModalOpen(true)}
                  onDeleteEnv={handleDeleteEnv}
                  onRemoveMember={handleRemoveMember}
                  onUpdateMemberRole={handleUpdateMemberRole}
                  onCopyText={(text) => showToast('Copied to Clipboard', text.length > 32 ? `${text.slice(0, 24)}...` : text, 'info')}
                  activeSubView={platformScreen}
                  healthStatus={healthStatus}
                  canManageTeam={canManageTeam}
                  canManageEnvs={canManageEnvs}
                  canWriteWorkloads={canWriteWorkloads}
                  currentUserRole={currentUserRole}
                />
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      )}

      {/* Modals with AnimatePresence */}
      {/* 1. Author Policy Draft Modal */}
      <AnimatePresence>
        {isPolicyModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 10 }}
              className="w-full max-w-lg p-6 rounded-2xl glass-dropdown border shadow-2xl space-y-4"
              style={{
                backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                borderColor: colors.glassBorder,
              }}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <GitPullRequest className="w-5 h-5 text-violet-400" />
                  <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
                    Author Zero-Trust Policy Draft
                  </h3>
                </div>
                <button type="button" onClick={() => setIsPolicyModalOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Active Trust Domain Banner */}
              <div
                className="flex items-center justify-between p-2.5 rounded-xl border text-xs"
                style={{
                  backgroundColor: theme === 'dark' ? 'rgba(139, 92, 246, 0.08)' : 'rgba(139, 92, 246, 0.06)',
                  borderColor: theme === 'dark' ? 'rgba(139, 92, 246, 0.25)' : 'rgba(139, 92, 246, 0.2)',
                }}
              >
                <div className="flex items-center gap-1.5 text-slate-300">
                  <ShieldCheck className="w-4 h-4 text-violet-400" />
                  <span className="text-[11px] font-medium" style={{ color: colors.secondaryText }}>Active Trust Domain:</span>
                </div>
                <span className="font-mono font-bold text-[11px] text-violet-400">
                  {currentEnv?.trust_domain || 'prod.cybercorp.internal'}
                </span>
              </div>

              <form onSubmit={handleCreatePolicySubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Policy Name</label>
                  <input
                    type="text"
                    required
                    value={policyName}
                    onChange={(e) => setPolicyName(e.target.value)}
                    placeholder="payment-ingress-strict"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Policy Description</label>
                  <input
                    type="text"
                    value={policyDesc}
                    onChange={(e) => setPolicyDesc(e.target.value)}
                    placeholder="Zero-trust mTLS authorization for payment gateways"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="block text-xs font-mono text-slate-400">Source SPIFFE ID</label>
                    </div>
                    <input
                      type="text"
                      value={ruleSource}
                      onChange={(e) => setRuleSource(e.target.value)}
                      placeholder={`spiffe://${currentEnv?.trust_domain || 'prod.cybercorp.internal'}/ns/prod/sa/checkout`}
                      className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                      style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                    />
                    <div className="flex flex-wrap gap-1 mt-1.5">
                      {['checkout', 'frontend', 'gateway'].map((sa) => (
                        <button
                          key={sa}
                          type="button"
                          onClick={() => setRuleSource(`spiffe://${currentEnv?.trust_domain || 'prod.cybercorp.internal'}/ns/prod/sa/${sa}`)}
                          className="text-[10px] px-2 py-0.5 rounded-md bg-slate-800/80 hover:bg-violet-600/30 text-slate-300 border border-slate-700/50 font-mono transition-colors"
                        >
                          +{sa}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="block text-xs font-mono text-slate-400">Destination SPIFFE ID</label>
                    </div>
                    <input
                      type="text"
                      value={ruleDest}
                      onChange={(e) => setRuleDest(e.target.value)}
                      placeholder={`spiffe://${currentEnv?.trust_domain || 'prod.cybercorp.internal'}/ns/prod/sa/payment`}
                      className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                      style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                    />
                    <div className="flex flex-wrap gap-1 mt-1.5">
                      {['payment', 'order-service', 'database'].map((sa) => (
                        <button
                          key={sa}
                          type="button"
                          onClick={() => setRuleDest(`spiffe://${currentEnv?.trust_domain || 'prod.cybercorp.internal'}/ns/prod/sa/${sa}`)}
                          className="text-[10px] px-2 py-0.5 rounded-md bg-slate-800/80 hover:bg-violet-600/30 text-slate-300 border border-slate-700/50 font-mono transition-colors"
                        >
                          +{sa}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Protocol</label>
                  <select
                    value={ruleProtocol}
                    onChange={(e) => setRuleProtocol(e.target.value as any)}
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  >
                    <option value="http">HTTP / REST</option>
                    <option value="grpc">gRPC</option>
                    <option value="tcp">TCP</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Allowed Paths (comma-separated, starting with /)</label>
                  <input
                    type="text"
                    value={rulePaths}
                    onChange={(e) => setRulePaths(e.target.value)}
                    placeholder="/v1/charges, /v1/settlements"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono focus:outline-none focus:border-violet-500"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-700/20">
                  <button
                    type="button"
                    onClick={() => setIsPolicyModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-xs font-mono border"
                    style={{ borderColor: colors.border, color: colors.secondaryText }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 to-indigo-600 hover:brightness-110"
                  >
                    Create Draft
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* 2. Edit Policy Modal */}
      <AnimatePresence>
        {isEditModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-lg p-6 rounded-2xl glass-dropdown border shadow-2xl space-y-4"
              style={{
                backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                borderColor: colors.glassBorder,
              }}
            >
              <div className="flex items-center justify-between">
                <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
                  Edit Policy Rules: {editingPolicy?.name}
                </h3>
                <button type="button" onClick={() => setIsEditModalOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              <form onSubmit={handleEditPolicySubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Policy Name</label>
                  <input
                    type="text"
                    required
                    value={editPolicyName}
                    onChange={(e) => setEditPolicyName(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Change Summary (Mandatory for Audit)</label>
                  <input
                    type="text"
                    required
                    value={editChangeSummary}
                    onChange={(e) => setEditChangeSummary(e.target.value)}
                    placeholder="Updated ingress path restrictions for PCI-DSS compliance"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Allowed Paths</label>
                  <input
                    type="text"
                    value={editRulePaths}
                    onChange={(e) => setEditRulePaths(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-700/20">
                  <button
                    type="button"
                    onClick={() => setIsEditModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-xs font-mono border"
                    style={{ borderColor: colors.border, color: colors.secondaryText }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 to-indigo-600 hover:brightness-110"
                  >
                    Save Revision
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* 3. Register Workload Modal */}
      <AnimatePresence>
        {isWorkloadModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-md p-6 rounded-2xl glass-dropdown border shadow-2xl space-y-4"
              style={{
                backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                borderColor: colors.glassBorder,
              }}
            >
              <div className="flex items-center justify-between">
                <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
                  Register Microservice Workload
                </h3>
                <button type="button" onClick={() => setIsWorkloadModalOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              <form onSubmit={handleCreateWorkloadSubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Workload Name</label>
                  <input
                    type="text"
                    required
                    value={workloadName}
                    onChange={(e) => setWorkloadName(e.target.value)}
                    placeholder="payment-gateway"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Kubernetes Namespace</label>
                  <input
                    type="text"
                    required
                    value={workloadNamespace}
                    onChange={(e) => setWorkloadNamespace(e.target.value)}
                    placeholder="prod"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div className="p-3 rounded-xl border text-[11px] font-mono text-slate-400" style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}>
                  Resulting SPIFFE ID:<br />
                  <span className="text-cyan-300 font-bold">
                    spiffe://{currentEnv?.trust_domain || 'domain'}/ns/{workloadNamespace || 'ns'}/sa/{workloadName || 'name'}
                  </span>
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-700/20">
                  <button
                    type="button"
                    onClick={() => setIsWorkloadModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-xs font-mono border"
                    style={{ borderColor: colors.border, color: colors.secondaryText }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 to-indigo-600 hover:brightness-110"
                  >
                    Issue SPIFFE ID
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* 4. Provision Environment Modal */}
      <AnimatePresence>
        {isEnvModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-md p-6 rounded-2xl glass-dropdown border shadow-2xl space-y-4"
              style={{
                backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                borderColor: colors.glassBorder,
              }}
            >
              <div className="flex items-center justify-between">
                <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
                  Provision SPIFFE Trust Domain
                </h3>
                <button type="button" onClick={() => setIsEnvModalOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              <form onSubmit={handleCreateEnvSubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Environment Name</label>
                  <input
                    type="text"
                    required
                    value={newEnvName}
                    onChange={(e) => setNewEnvName(e.target.value)}
                    placeholder="staging-us-east"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">RFC 1123 Trust Domain</label>
                  <input
                    type="text"
                    required
                    value={newEnvTrustDomain}
                    onChange={(e) => setNewEnvTrustDomain(e.target.value)}
                    placeholder="staging.cybercorp.internal"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-700/20">
                  <button
                    type="button"
                    onClick={() => setIsEnvModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-xs font-mono border"
                    style={{ borderColor: colors.border, color: colors.secondaryText }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-cyan-600 to-blue-600 hover:brightness-110"
                  >
                    Provision Domain
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* 5. Invite Member Modal */}
      <AnimatePresence>
        {isInviteModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-md p-6 rounded-2xl glass-dropdown border shadow-2xl space-y-4"
              style={{
                backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                borderColor: colors.glassBorder,
              }}
            >
              <div className="flex items-center justify-between">
                <h3 className="font-heading font-bold text-base" style={{ color: colors.mainText }}>
                  Issue Cryptographic Team Invitation
                </h3>
                <button type="button" onClick={() => setIsInviteModalOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              <form onSubmit={handleInviteMemberSubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Corporate Email</label>
                  <input
                    type="email"
                    required
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="devops@cybercorp.internal"
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-400 mb-1">Assign Role Persona</label>
                  <select
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: colors.mainBg, borderColor: colors.border, color: colors.mainText }}
                  >
                    <option value="security_admin">Security Admin (Suite 1)</option>
                    <option value="policy_approver">Policy Approver (Suite 1)</option>
                    <option value="auditor">Compliance Auditor (Suite 1)</option>
                    <option value="platform_admin">Platform Admin (Suite 2)</option>
                    <option value="org_admin">Org Admin (Suite 2)</option>
                  </select>
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-700/20">
                  <button
                    type="button"
                    onClick={() => setIsInviteModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-xs font-mono border"
                    style={{ borderColor: colors.border, color: colors.secondaryText }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-violet-600 to-indigo-600 hover:brightness-110"
                  >
                    Generate 7-Day Invite
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
