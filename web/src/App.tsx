import { useState, useEffect } from 'react';
import { 
  Shield, Server, Lock, FileText, AlertTriangle, 
  CheckCircle, Play, Building, Activity, RefreshCw, X, PlusCircle,
  LogOut, User as UserIcon, ArrowRight, UserPlus, Users, Mail, Trash2, Copy, Check,
  History, Code, Edit3, RotateCcw, Download, Bell, CheckCircle2, Filter, Send
} from 'lucide-react';
import { api, getSessionToken } from './api';
import { 
  Organization, Environment, Workload, Policy, PolicyVersion, EnvoyCompilationResult, SecurityEvent, SecurityStats,
  AuditEvent, SimulationResult, PolicyRule, User, OrganizationMember, Invitation, AlertWebhookConfig
} from './types';

function isWorkloadOnline(w: Workload): boolean {
  if (!w.last_heartbeat) return false;
  const hbTime = new Date(w.last_heartbeat).getTime();
  const now = Date.now();
  return (now - hbTime) < 120 * 1000;
}

function formatHeartbeat(w: Workload): string {
  if (!w.last_heartbeat) return 'Never (Pending)';
  const diffSec = Math.floor((Date.now() - new Date(w.last_heartbeat).getTime()) / 1000);
  if (diffSec < 0) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHour = Math.floor(diffMin / 60);
  return `${diffHour}h ago`;
}

export function App() {
  const [activeTab, setActiveTab] = useState<'overview' | 'workloads' | 'policies' | 'simulator' | 'team' | 'security' | 'audit' | 'licensing'>('overview');
  const [healthStatus, setHealthStatus] = useState<string>('Checking...');
  const [currentOrg, setCurrentOrg] = useState<Organization | null>(null);
  const [currentEnv, setCurrentEnv] = useState<Environment | null>(null);
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Sprint 1: User & Authentication State
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [currentUserRole, setCurrentUserRole] = useState<string>('org_admin');
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authFullName, setAuthFullName] = useState('');
  const [authOrgName, setAuthOrgName] = useState('');
  const [authPlan, setAuthPlan] = useState<'starter' | 'business' | 'enterprise'>('business');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [isInitializing, setIsInitializing] = useState(true);

  // Sprint 3: Team Members & Invitations State
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [isInviteModalOpen, setIsInviteModalOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('security_admin');
  const [inviteLoading, setInviteLoading] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState<string | null>(null);

  // Sprint 4: Multi-Environment & Trust Domain State
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [isEnvModalOpen, setIsEnvModalOpen] = useState(false);
  const [newEnvName, setNewEnvName] = useState('staging');
  const [newEnvTrustDomain, setNewEnvTrustDomain] = useState('staging.acme.securemesh');
  const [newEnvDesc, setNewEnvDesc] = useState('Pre-production staging cluster');
  const [envError, setEnvError] = useState<string | null>(null);
  const [envLoading, setEnvLoading] = useState(false);

  // Modals state
  const [isWorkloadModalOpen, setIsWorkloadModalOpen] = useState(false);
  const [isPolicyModalOpen, setIsPolicyModalOpen] = useState(false);

  // New Workload Form State
  const [workloadName, setWorkloadName] = useState('inventory-service');
  const [workloadNamespace, setWorkloadNamespace] = useState('prod');
  const [workloadSubpath, setWorkloadSubpath] = useState('');
  const [workloadError, setWorkloadError] = useState<string | null>(null);

  // New Policy Form State
  const [policyName, setPolicyName] = useState('service-to-service-policy');
  const [policyDesc, setPolicyDesc] = useState('Authorization rules for microservice communication');
  const [ruleSource, setRuleSource] = useState('');
  const [ruleDest, setRuleDest] = useState('');
  const [ruleProtocol, setRuleProtocol] = useState<'http' | 'grpc' | 'tcp'>('http');
  const [ruleMethods, setRuleMethods] = useState<string[]>(['POST', 'GET']);
  const [rulePaths, setRulePaths] = useState('/v1/items, /v1/status');
  const [ruleAction, setRuleAction] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [policyError, setPolicyError] = useState<string | null>(null);

  // Sprint 5: Version History & xDS Preview State
  const [isVersionModalOpen, setIsVersionModalOpen] = useState(false);
  const [selectedPolicyForVersions, setSelectedPolicyForVersions] = useState<Policy | null>(null);
  const [policyVersions, setPolicyVersions] = useState<PolicyVersion[]>([]);
  const [isLoadingVersions, setIsLoadingVersions] = useState(false);
  const [compiledXDS, setCompiledXDS] = useState<EnvoyCompilationResult | null>(null);
  const [activeVersionModalTab, setActiveVersionModalTab] = useState<'history' | 'xds'>('history');
  const [copiedXDS, setCopiedXDS] = useState(false);

  // Sprint 5: Edit Policy State
  const [isEditPolicyModalOpen, setIsEditPolicyModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<Policy | null>(null);
  const [editPolicyName, setEditPolicyName] = useState('');
  const [editPolicyDesc, setEditPolicyDesc] = useState('');
  const [editChangeSummary, setEditChangeSummary] = useState('');
  const [editRuleSource, setEditRuleSource] = useState('');
  const [editRuleDest, setEditRuleDest] = useState('');
  const [editRuleProtocol, setEditRuleProtocol] = useState<'http' | 'grpc' | 'tcp'>('http');
  const [editRuleMethods, setEditRuleMethods] = useState<string[]>(['POST', 'GET']);
  const [editRulePaths, setEditRulePaths] = useState('');
  const [editRuleAction, setEditRuleAction] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [editPolicyError, setEditPolicyError] = useState<string | null>(null);
  const [isUpdatingPolicy, setIsUpdatingPolicy] = useState(false);

  // Simulation Form State
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('');
  const [simSource, setSimSource] = useState('spiffe://prod.acme.securemesh/ns/prod/sa/order-service');
  const [simDest, setSimDest] = useState('spiffe://prod.acme.securemesh/ns/prod/sa/payment-service');
  const [simMethod, setSimMethod] = useState('POST');
  const [simPath, setSimPath] = useState('/v1/charges');
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);

  // Sprint 6: Security Telemetry & Audit Export State
  const [securityStats, setSecurityStats] = useState<SecurityStats | null>(null);
  const [filterDecision, setFilterDecision] = useState<string>('ALL');
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [filterSourceQuery, setFilterSourceQuery] = useState<string>('');
  const [isExportingAudit, setIsExportingAudit] = useState<boolean>(false);
  const [auditVerifyResult, setAuditVerifyResult] = useState<{ total_events: number; verified_events: number; tampered_events: number; integrity_status: string } | null>(null);
  const [isVerifyingAudit, setIsVerifyingAudit] = useState<boolean>(false);
  const [isWebhookModalOpen, setIsWebhookModalOpen] = useState<boolean>(false);
  const [, setWebhookConfig] = useState<AlertWebhookConfig | null>(null);
  const [webhookUrlInput, setWebhookUrlInput] = useState<string>('');
  const [webhookSecretInput, setWebhookSecretInput] = useState<string>('');
  const [webhookEnabledInput, setWebhookEnabledInput] = useState<boolean>(true);
  const [isTestingWebhook, setIsTestingWebhook] = useState<boolean>(false);
  const [webhookTestResult, setWebhookTestResult] = useState<string | null>(null);

  // RBAC Permission Gates derived from active role
  const canWriteWorkloads = ['platform_admin', 'org_owner', 'org_admin', 'security_admin', 'automation_client'].includes(currentUserRole);
  const canWritePolicies = ['platform_admin', 'org_owner', 'org_admin', 'security_admin'].includes(currentUserRole);
  const canDeployPolicies = ['platform_admin', 'org_owner', 'org_admin', 'policy_approver'].includes(currentUserRole);
  const canManageTeam = ['platform_admin', 'org_owner', 'org_admin'].includes(currentUserRole);
  const canManageEnvironments = ['platform_admin', 'org_owner', 'org_admin'].includes(currentUserRole);

  async function handleSwitchEnvironment(targetEnvId: string) {
    const selected = environments.find(e => e.id === targetEnvId);
    if (!selected) return;
    setCurrentEnv(selected);
    await refreshData(selected.id, currentOrg?.id);
    setSuccessMsg(`Switched active environment to "${selected.name}" (${selected.trust_domain})`);
    setTimeout(() => setSuccessMsg(null), 3500);
  }

  async function handleCreateEnvironment(e: React.FormEvent) {
    e.preventDefault();
    if (!currentOrg) return;
    setEnvLoading(true);
    setEnvError(null);
    try {
      const created = await api.createEnvironment({
        organization_id: currentOrg.id,
        name: newEnvName.trim(),
        trust_domain: newEnvTrustDomain.trim().toLowerCase(),
        description: newEnvDesc.trim(),
      });
      const updatedEnvs = [...environments, created];
      setEnvironments(updatedEnvs);
      setCurrentEnv(created);
      setIsEnvModalOpen(false);
      setSuccessMsg(`Environment "${created.name}" created with trust domain "${created.trust_domain}"`);
      setTimeout(() => setSuccessMsg(null), 4000);
      await refreshData(created.id, currentOrg.id);
    } catch (err: any) {
      setEnvError(err.message || 'Failed to create environment');
    } finally {
      setEnvLoading(false);
    }
  }

  async function handleDeleteEnvironment(envId: string) {
    if (!currentOrg) return;
    if (environments.length <= 1) {
      setErrorMsg("Cannot delete the organization's sole remaining environment.");
      return;
    }
    const envToDelete = environments.find(e => e.id === envId);
    if (!confirm(`Are you sure you want to delete environment "${envToDelete?.name}"? All associated workloads and policies will be removed.`)) return;
    try {
      setErrorMsg(null);
      await api.deleteEnvironment(envId, true);
      const remaining = environments.filter(e => e.id !== envId);
      setEnvironments(remaining);
      const nextEnv = remaining[0];
      setCurrentEnv(nextEnv);
      setSuccessMsg(`Environment deleted. Switched to "${nextEnv.name}".`);
      setTimeout(() => setSuccessMsg(null), 4000);
      await refreshData(nextEnv.id, currentOrg.id);
    } catch (err: any) {
      setErrorMsg(`Failed to delete environment: ${err.message}`);
    }
  }

  async function handleCreateInvite(e: React.FormEvent) {
    e.preventDefault();
    if (!currentOrg) return;
    setInviteLoading(true);
    setInviteError(null);
    try {
      const inv = await api.createInvitation(currentOrg.id, {
        email: inviteEmail,
        role_id: inviteRole,
      });
      setInvitations([inv, ...invitations]);
      setIsInviteModalOpen(false);
      setInviteEmail('');
      setSuccessMsg(`Invitation dispatched to ${inv.email} as ${inv.role_id}`);
      setTimeout(() => setSuccessMsg(null), 4000);
      if (currentEnv) refreshData(currentEnv.id, currentOrg.id);
    } catch (err: any) {
      setInviteError(err.message || 'Failed to create invitation');
    } finally {
      setInviteLoading(false);
    }
  }

  async function handleRevokeInvite(invId: string) {
    if (!currentOrg) return;
    try {
      await api.revokeInvitation(currentOrg.id, invId);
      setInvitations(invitations.map(i => i.id === invId ? { ...i, status: 'revoked' } : i));
      setSuccessMsg('Invitation revoked successfully');
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      setErrorMsg(`Failed to revoke invitation: ${err.message}`);
    }
  }

  async function handleUpdateMemberRole(userId: string, newRole: string) {
    if (!currentOrg) return;
    try {
      setErrorMsg(null);
      await api.updateMemberRole(currentOrg.id, userId, newRole);
      setMembers(members.map(m => m.user_id === userId ? { ...m, role_id: newRole } : m));
      setSuccessMsg(`Updated member role to ${newRole}`);
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      setErrorMsg(`Failed to update member role: ${err.message}`);
    }
  }

  async function handleRemoveMember(userId: string, memberEmail: string) {
    if (!currentOrg) return;
    if (!confirm(`Are you sure you want to remove ${memberEmail} from this organization?`)) return;
    try {
      setErrorMsg(null);
      await api.removeMember(currentOrg.id, userId);
      setMembers(members.filter(m => m.user_id !== userId));
      setSuccessMsg(`Removed ${memberEmail} from organization`);
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      setErrorMsg(`Failed to remove member: ${err.message}`);
    }
  }

  function handleCopyInviteLink(token: string) {
    const inviteUrl = `${window.location.origin}/invite/${token}`;
    navigator.clipboard.writeText(inviteUrl);
    setCopiedToken(token);
    setTimeout(() => setCopiedToken(null), 2500);
  }

  async function handleSwitchRole(targetRole: string) {
    try {
      setErrorMsg(null);
      const res = await api.switchRole(targetRole);
      setCurrentUserRole(res.role);
      setSuccessMsg(`Switched active session role to "${targetRole}". Dynamic permissions updated.`);
      setTimeout(() => setSuccessMsg(null), 4000);
      if (currentEnv) refreshData(currentEnv.id);
    } catch (err: any) {
      setErrorMsg(`Failed to switch role: ${err.message}`);
    }
  }

  // Initialize and load default state with periodic telemetry auto-refresh
  useEffect(() => {
    initApp();
    const timer = setInterval(() => {
      if (currentEnv) {
        refreshData(currentEnv.id);
      }
    }, 10000);
    return () => clearInterval(timer);
  }, [currentEnv?.id]);

  async function initApp() {
    try {
      setErrorMsg(null);
      // Check Readiness & Health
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
            let envs = await api.listEnvironments(profile.organization.id).catch(() => []);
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
      setErrorMsg(`Connection error: ${err.message}. Please verify the SecureMesh control plane is running.`);
    } finally {
      setIsInitializing(false);
    }
  }

  async function handleLogin(e?: React.FormEvent, customEmail?: string, customPassword?: string) {
    if (e) e.preventDefault();
    setAuthLoading(true);
    setAuthError(null);
    try {
      const email = customEmail !== undefined ? customEmail : authEmail;
      const pwd = customPassword !== undefined ? customPassword : authPassword;
      const res = await api.login({ email, password: pwd });
      setCurrentUser(res.user);
      setCurrentUserRole(res.role);
      if (res.organization) {
        setCurrentOrg(res.organization);
        let envs = await api.listEnvironments(res.organization.id).catch(() => []);
        if (envs.length === 0) {
          const createdEnv = await api.createEnvironment({
            organization_id: res.organization.id,
            name: 'production',
            trust_domain: `${res.organization.slug}.securemesh`,
            description: 'Default production environment',
          }).catch(() => null);
          if (createdEnv) envs = [createdEnv];
        }
        setEnvironments(envs);
        if (envs.length > 0) {
          setCurrentEnv(envs[0]);
          await refreshData(envs[0].id, res.organization.id);
        }
      }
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
        let envs = await api.listEnvironments(res.organization.id).catch(() => []);
        setEnvironments(envs);
        if (envs.length > 0) {
          setCurrentEnv(envs[0]);
          await refreshData(envs[0].id, res.organization.id);
        }
      }
    } catch (err: any) {
      setAuthError(err.message || 'Registration failed.');
    } finally {
      setAuthLoading(false);
    }
  }

  function handleLogout() {
    api.logout();
    setCurrentUser(null);
    setCurrentOrg(null);
    setCurrentEnv(null);
    setEnvironments([]);
    setWorkloads([]);
    setPolicies([]);
    setSecurityEvents([]);
    setAuditEvents([]);
    setMembers([]);
    setInvitations([]);
    setAuthEmail('');
    setAuthPassword('');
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
      setWorkloads(wList);
      setPolicies(pList);
      setSecurityEvents(sEvents);
      setAuditEvents(aEvents);
      if (sStats) setSecurityStats(sStats);
      if (mList.length > 0) setMembers(mList);
      if (iList.length > 0) setInvitations(iList);

      if (pList.length > 0 && !selectedPolicyId) {
        setSelectedPolicyId(pList[0].id);
        if (pList[0].rules.length > 0) {
          setSimSource(pList[0].rules[0].source_spiffe_id);
          setSimDest(pList[0].rules[0].destination_spiffe_id);
          if (pList[0].rules[0].methods && pList[0].rules[0].methods.length > 0) {
            setSimMethod(pList[0].rules[0].methods[0]);
          }
          if (pList[0].rules[0].paths && pList[0].rules[0].paths.length > 0) {
            setSimPath(pList[0].rules[0].paths[0]);
          }
        }
      }

      // Pre-populate policy source/dest defaults if empty
      if (wList.length >= 2) {
        if (!ruleSource) setRuleSource(wList[0].spiffe_id);
        if (!ruleDest) setRuleDest(wList[1].spiffe_id);
      } else if (wList.length === 1 && !ruleSource) {
        setRuleSource(wList[0].spiffe_id);
      }
    } catch (e: any) {
      setErrorMsg(e.message);
    }
  }

  // Workload Registration Submit Handler
  async function handleRegisterWorkloadSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentEnv) {
      setWorkloadError('No active environment selected.');
      return;
    }

    const cleanName = workloadName.trim().replace(/\s+/g, '-');
    const cleanNs = workloadNamespace.trim().replace(/\s+/g, '-');
    if (!cleanName || !cleanNs) {
      setWorkloadError('Workload name and namespace are required.');
      return;
    }

    let spiffeId = `spiffe://${currentEnv.trust_domain}/ns/${cleanNs}/sa/${cleanName}`;
    if (workloadSubpath.trim()) {
      const cleanSub = workloadSubpath.trim().replace(/^\/+/, '').replace(/\s+/g, '-');
      spiffeId += `/${cleanSub}`;
    }

    try {
      setWorkloadError(null);
      await api.createWorkload({
        environment_id: currentEnv.id,
        name: cleanName,
        spiffe_id: spiffeId,
      });

      setSuccessMsg(`Workload '${cleanName}' registered successfully with SPIFFE ID: ${spiffeId}`);
      setIsWorkloadModalOpen(false);
      setWorkloadName('');
      setWorkloadSubpath('');
      await refreshData(currentEnv.id);
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      setWorkloadError(err.message || 'Failed to register workload.');
    }
  }

  // Policy Creation Submit Handler
  async function handleCreatePolicySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!currentEnv) {
      setPolicyError('No active environment selected.');
      return;
    }

    const cleanPolicyName = policyName.trim();
    if (!cleanPolicyName) {
      setPolicyError('Policy name is required.');
      return;
    }

    const src = ruleSource.trim();
    const dst = ruleDest.trim();
    if (!src || !dst) {
      setPolicyError('Source and Destination SPIFFE identities are required.');
      return;
    }

    // Parse paths from comma-separated input
    const parsedPaths = rulePaths
      .split(',')
      .map((p) => p.trim())
      .filter((p) => p.length > 0)
      .map((p) => (p.startsWith('/') || p === '*' ? p : `/${p}`));

    if (parsedPaths.length === 0) {
      parsedPaths.push('/*');
    }

    const rule: PolicyRule = {
      source_spiffe_id: src,
      destination_spiffe_id: dst,
      protocol: ruleProtocol,
      methods: ruleMethods.length > 0 ? ruleMethods : ['*'],
      paths: parsedPaths,
      action: ruleAction,
    };

    try {
      setPolicyError(null);
      const created = await api.createPolicy({
        environment_id: currentEnv.id,
        name: cleanPolicyName,
        description: policyDesc.trim(),
        rules: [rule],
      });

      setSuccessMsg(`Policy draft '${cleanPolicyName}' created successfully.`);
      setIsPolicyModalOpen(false);
      setSelectedPolicyId(created.id);
      await refreshData(currentEnv.id);
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      setPolicyError(err.message || 'Failed to create policy draft.');
    }
  }

  // Dry-Run Simulation Handler
  async function handleRunSimulation() {
    if (policies.length === 0) {
      setErrorMsg('No policies currently exist. Please click "+ Create Policy Draft" to define an authorization policy first.');
      return;
    }

    try {
      const targetPolicy = policies.find((p) => p.id === selectedPolicyId) || policies[0];
      const res = await api.simulatePolicy(targetPolicy.id, {
        source_spiffe_id: simSource.trim(),
        destination_spiffe_id: simDest.trim(),
        protocol: 'http',
        method: simMethod,
        path: simPath.trim(),
      });
      setSimResult(res);
    } catch (e: any) {
      setErrorMsg(`Simulation error: ${e.message}`);
    }
  }

  // Deploy Policy to Envoy Sidecars
  async function handleDeployPolicy(policyId: string) {
    try {
      const res = await api.deployPolicy(policyId);
      setSuccessMsg(`Policy deployed successfully! Active Envoy xDS Hash: ${res.config_hash.substring(0, 16)}...`);
      if (currentEnv) refreshData(currentEnv.id);
      setTimeout(() => setSuccessMsg(null), 5000);
    } catch (e: any) {
      setErrorMsg(`Deployment failed: ${e.message}`);
    }
  }

  // Sprint 5: Open Version History & Envoy xDS Modal
  async function openVersionHistoryModal(pol: Policy) {
    setSelectedPolicyForVersions(pol);
    setIsVersionModalOpen(true);
    setIsLoadingVersions(true);
    setActiveVersionModalTab('history');
    setCompiledXDS(null);
    try {
      const [versions, xds] = await Promise.all([
        api.listPolicyVersions(pol.id),
        api.compilePolicy(pol.id)
      ]);
      setPolicyVersions(versions);
      setCompiledXDS(xds);
    } catch (e: any) {
      setErrorMsg(`Failed to load policy versions or xDS: ${e.message}`);
    } finally {
      setIsLoadingVersions(false);
    }
  }

  // Sprint 5: Open Edit Policy Draft Modal
  function openEditPolicyModal(pol: Policy) {
    setEditingPolicy(pol);
    setEditPolicyName(pol.name);
    setEditPolicyDesc(pol.description || '');
    setEditChangeSummary(`Revision ${pol.current_version + 1} rule update`);
    if (pol.rules && pol.rules.length > 0) {
      const firstRule = pol.rules[0];
      setEditRuleSource(firstRule.source_spiffe_id);
      setEditRuleDest(firstRule.destination_spiffe_id);
      setEditRuleProtocol(firstRule.protocol);
      setEditRuleMethods(firstRule.methods && firstRule.methods.length > 0 ? firstRule.methods : ['POST', 'GET']);
      setEditRulePaths(firstRule.paths ? firstRule.paths.join(', ') : '');
      setEditRuleAction(firstRule.action);
    } else {
      setEditRuleSource(`spiffe://${currentEnv?.trust_domain || 'domain'}/ns/prod/sa/order-service`);
      setEditRuleDest(`spiffe://${currentEnv?.trust_domain || 'domain'}/ns/prod/sa/payment-service`);
      setEditRuleProtocol('http');
      setEditRuleMethods(['POST', 'GET']);
      setEditRulePaths('/v1/charges, /v1/refunds');
      setEditRuleAction('ALLOW');
    }
    setEditPolicyError(null);
    setIsEditPolicyModalOpen(true);
  }

  // Sprint 5: Submit Edit Policy
  async function handleEditPolicySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!editingPolicy) return;
    setIsUpdatingPolicy(true);
    setEditPolicyError(null);

    const parsedPaths = editRulePaths
      .split(',')
      .map(p => p.trim())
      .filter(p => p.length > 0);

    const rules: PolicyRule[] = [
      {
        source_spiffe_id: editRuleSource.trim(),
        destination_spiffe_id: editRuleDest.trim(),
        protocol: editRuleProtocol,
        methods: editRuleMethods,
        paths: parsedPaths.length > 0 ? parsedPaths : ['*'],
        action: editRuleAction,
      }
    ];

    try {
      const updated = await api.updatePolicy(editingPolicy.id, {
        name: editPolicyName.trim(),
        description: editPolicyDesc.trim(),
        change_summary: editChangeSummary.trim(),
        rules,
      });

      setSuccessMsg(`Policy '${updated.name}' updated to Version ${updated.current_version}! New Envoy xDS bundle compiled.`);
      setIsEditPolicyModalOpen(false);
      if (currentEnv) refreshData(currentEnv.id);
      setTimeout(() => setSuccessMsg(null), 5000);
    } catch (err: any) {
      setEditPolicyError(err.message || 'Failed to update policy rules.');
    } finally {
      setIsUpdatingPolicy(false);
    }
  }

  // Rollback Policy to Previous or Targeted Version
  async function handleRollbackPolicy(policyId: string, targetVersion?: number) {
    try {
      const res = await api.rollbackPolicy(policyId, targetVersion);
      setSuccessMsg(`Policy successfully rolled back to Version ${res.rolled_back_to_version}!`);
      if (currentEnv) refreshData(currentEnv.id);
      if (selectedPolicyForVersions && selectedPolicyForVersions.id === policyId) {
        // Refresh version modal content
        const [versions, xds] = await Promise.all([
          api.listPolicyVersions(policyId),
          api.compilePolicy(policyId)
        ]);
        setPolicyVersions(versions);
        setCompiledXDS(xds);
        setSelectedPolicyForVersions(prev => prev ? { ...prev, current_version: res.rolled_back_to_version, status: 'rolled_back' } : null);
      }
      setTimeout(() => setSuccessMsg(null), 5000);
    } catch (e: any) {
      setErrorMsg(`Rollback failed: ${e.message}`);
    }
  }

  // Sprint 6: Audit Export & Integrity Verification Handlers
  async function handleExportAuditJSON() {
    setIsExportingAudit(true);
    try {
      const report = await api.exportAuditEventsJSON(1000);
      const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(report, null, 2));
      const downloadAnchor = document.createElement('a');
      downloadAnchor.setAttribute('href', dataStr);
      downloadAnchor.setAttribute('download', `securemesh-audit-report-${Date.now()}.json`);
      document.body.appendChild(downloadAnchor);
      downloadAnchor.click();
      downloadAnchor.remove();
      setSuccessMsg(`Audit trail exported as JSON (${report.total_records} records, ${report.integrity_status})`);
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (e: any) {
      setErrorMsg(`Export failed: ${e.message}`);
    } finally {
      setIsExportingAudit(false);
    }
  }

  async function handleExportAuditCSV() {
    setIsExportingAudit(true);
    try {
      const token = getSessionToken();
      const res = await fetch(api.getAuditExportCSVUrl(1000), {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) throw new Error('Failed to generate CSV export');
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `securemesh-audit-${Date.now()}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setSuccessMsg('Audit trail successfully exported as CSV');
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (e: any) {
      setErrorMsg(`CSV Export failed: ${e.message}`);
    } finally {
      setIsExportingAudit(false);
    }
  }

  async function handleVerifyAuditIntegrity() {
    setIsVerifyingAudit(true);
    try {
      const res = await api.verifyAuditIntegrity();
      setAuditVerifyResult(res);
      if (res.all_hashes_valid) {
        setSuccessMsg(`100% Cryptographic Integrity Verified: All ${res.total_events} audit events have valid SHA-256 hashes.`);
      } else {
        setErrorMsg(`TAMPERING DETECTED: ${res.tampered_events} audit events failed cryptographic hash validation.`);
      }
      setTimeout(() => setSuccessMsg(null), 6000);
    } catch (e: any) {
      setErrorMsg(`Integrity verification failed: ${e.message}`);
    } finally {
      setIsVerifyingAudit(false);
    }
  }

  // Sprint 6: SIEM Webhook Handlers
  async function openWebhookModal() {
    setWebhookTestResult(null);
    try {
      const cfg = await api.getAlertWebhook();
      setWebhookConfig(cfg);
      setWebhookUrlInput(cfg.webhook_url || '');
      setWebhookSecretInput(cfg.secret_token || '');
      setWebhookEnabledInput(cfg.enabled);
    } catch {
      setWebhookUrlInput('');
      setWebhookSecretInput('');
      setWebhookEnabledInput(true);
    }
    setIsWebhookModalOpen(true);
  }

  async function handleSaveWebhook(e: React.FormEvent) {
    e.preventDefault();
    try {
      const saved = await api.saveAlertWebhook({
        webhook_url: webhookUrlInput.trim(),
        secret_token: webhookSecretInput.trim(),
        enabled: webhookEnabledInput,
        events_filter: ['CRITICAL', 'DENIED_UNAUTHORIZED', 'DENIED_EXPIRED_CERT'],
      });
      setWebhookConfig(saved);
      setSuccessMsg('SIEM alert webhook endpoint updated successfully');
      setTimeout(() => setSuccessMsg(null), 4000);
      setIsWebhookModalOpen(false);
    } catch (e: any) {
      setErrorMsg(`Failed to save webhook: ${e.message}`);
    }
  }

  async function handleTestWebhook() {
    setIsTestingWebhook(true);
    setWebhookTestResult(null);
    try {
      const res = await api.testAlertWebhook();
      setWebhookTestResult(res.delivered ? 'Alert successfully delivered to webhook endpoint!' : `Test dispatched (Note: ${res.delivery_error || 'Response received'})`);
    } catch (e: any) {
      setWebhookTestResult(`Test dispatch error: ${e.message}`);
    } finally {
      setIsTestingWebhook(false);
    }
  }

  if (isInitializing) {
    return (
      <div style={{ display: 'flex', minHeight: '100vh', backgroundColor: '#030712', color: '#e2e8f0', alignItems: 'center', justifyContent: 'center', fontFamily: 'Inter, sans-serif' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <Shield style={{ color: '#38bdf8', width: '32px', height: '32px' }} />
          <span style={{ fontSize: '18px', fontWeight: 600 }}>Connecting to SecureMesh Control Plane...</span>
        </div>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <div style={{ display: 'flex', minHeight: '100vh', backgroundColor: '#030712', color: '#e2e8f0', fontFamily: 'Inter, sans-serif', alignItems: 'center', justifyContent: 'center', padding: '24px' }}>
        <div style={{ width: '100%', maxWidth: '480px', backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', padding: '32px', boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.5)' }}>
          {/* Logo & Header */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '8px' }}>
            <Shield style={{ color: '#38bdf8', width: '32px', height: '32px' }} />
            <div>
              <div style={{ fontSize: '22px', fontWeight: 700, color: '#f8fafc' }}>SecureMesh</div>
              <div style={{ fontSize: '12px', color: '#94a3b8' }}>Zero-Trust Workload Identity & Policy Platform</div>
            </div>
          </div>

          {/* System status pill */}
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', margin: '16px 0 24px', padding: '4px 10px', backgroundColor: '#1e293b', borderRadius: '16px', fontSize: '12px' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: healthStatus.includes('Operational') ? '#22c55e' : '#eab308' }} />
            <span style={{ color: '#94a3b8' }}>API Status: <strong style={{ color: '#f1f5f9' }}>{healthStatus}</strong></span>
          </div>

          {/* Tabs */}
          <div style={{ display: 'flex', borderBottom: '1px solid #334155', marginBottom: '24px' }}>
            <button
              onClick={() => { setAuthMode('login'); setAuthError(null); }}
              style={{ flex: 1, padding: '10px', border: 'none', background: 'none', borderBottom: authMode === 'login' ? '2px solid #38bdf8' : 'none', color: authMode === 'login' ? '#38bdf8' : '#94a3b8', fontWeight: 600, fontSize: '14px', cursor: 'pointer' }}
            >
              Sign In
            </button>
            <button
              onClick={() => { setAuthMode('register'); setAuthError(null); }}
              style={{ flex: 1, padding: '10px', border: 'none', background: 'none', borderBottom: authMode === 'register' ? '2px solid #38bdf8' : 'none', color: authMode === 'register' ? '#38bdf8' : '#94a3b8', fontWeight: 600, fontSize: '14px', cursor: 'pointer' }}
            >
              Create Account
            </button>
          </div>

          {authError && (
            <div style={{ padding: '12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '6px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
              {authError}
            </div>
          )}

          {authMode === 'login' ? (
            <form onSubmit={handleLogin}>
              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Work Email</label>
                <input
                  type="email"
                  required
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                  placeholder="admin@acme.com"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Password</label>
                <input
                  type="password"
                  required
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  placeholder="••••••••••••"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                style={{ width: '100%', padding: '12px', backgroundColor: '#0284c7', border: 'none', borderRadius: '6px', color: '#ffffff', fontWeight: 600, fontSize: '14px', cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
              >
                {authLoading ? 'Signing In...' : 'Sign In to Control Plane'}
                <ArrowRight style={{ width: '16px', height: '16px' }} />
              </button>

              {/* Demo Fill */}
              <div style={{ marginTop: '20px', paddingTop: '16px', borderTop: '1px solid #1e293b', textAlign: 'center' }}>
                <div style={{ fontSize: '12px', color: '#64748b', marginBottom: '8px' }}>Development & Quick Demo Access</div>
                <button
                  type="button"
                  onClick={() => {
                    setAuthEmail('admin@acme.com');
                    setAuthPassword('admin123');
                    handleLogin(undefined, 'admin@acme.com', 'admin123');
                  }}
                  style={{ padding: '8px 14px', backgroundColor: '#1e293b', border: '1px solid #38bdf8', borderRadius: '6px', color: '#38bdf8', fontSize: '12px', fontWeight: 600, cursor: 'pointer' }}
                >
                  ⚡ One-Click Demo Admin Login
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleRegister}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Full Name</label>
                <input
                  type="text"
                  required
                  value={authFullName}
                  onChange={(e) => setAuthFullName(e.target.value)}
                  placeholder="Jane Doe"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Work Email</label>
                <input
                  type="email"
                  required
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                  placeholder="jane@company.com"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Password (min. 8 characters)</label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  placeholder="••••••••••••"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Organization Name</label>
                <input
                  type="text"
                  value={authOrgName}
                  onChange={(e) => setAuthOrgName(e.target.value)}
                  placeholder="Acme Financial Corp"
                  style={{ width: '100%', padding: '10px 12px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '6px', color: '#f8fafc', fontSize: '14px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>Initial Subscription Plan</label>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '8px' }}>
                  {(['starter', 'business', 'enterprise'] as const).map((p) => (
                    <button
                      key={p}
                      type="button"
                      onClick={() => setAuthPlan(p)}
                      style={{
                        padding: '8px',
                        borderRadius: '6px',
                        border: authPlan === p ? '1px solid #38bdf8' : '1px solid #334155',
                        backgroundColor: authPlan === p ? '#1e293b' : 'transparent',
                        color: authPlan === p ? '#38bdf8' : '#94a3b8',
                        textTransform: 'capitalize',
                        fontSize: '12px',
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      {p}
                    </button>
                  ))}
                </div>
              </div>

              <button
                type="submit"
                disabled={authLoading}
                style={{ width: '100%', padding: '12px', backgroundColor: '#0284c7', border: 'none', borderRadius: '6px', color: '#ffffff', fontWeight: 600, fontSize: '14px', cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
              >
                {authLoading ? 'Creating Account...' : 'Create Organization & Account'}
                <UserPlus style={{ width: '16px', height: '16px' }} />
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', minHeight: '100vh', backgroundColor: '#090d16', color: '#e2e8f0', fontFamily: 'Inter, sans-serif' }}>
      {/* Sidebar Navigation */}
      <aside style={{ width: '260px', backgroundColor: '#0f172a', borderRight: '1px solid #1e293b', display: 'flex', flexDirection: 'column' }}>
        <div style={{ padding: '20px', borderBottom: '1px solid #1e293b', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Shield style={{ color: '#38bdf8', width: '28px', height: '28px' }} />
          <div>
            <div style={{ fontWeight: 700, fontSize: '18px', color: '#f8fafc' }}>SecureMesh</div>
            <div style={{ fontSize: '11px', color: '#94a3b8' }}>Zero-Trust Workload Platform</div>
          </div>
        </div>

        <nav style={{ padding: '16px 8px', display: 'flex', flexDirection: 'column', gap: '4px', flex: 1 }}>
          {[
            { id: 'overview', label: 'Overview', icon: Activity },
            { id: 'workloads', label: 'Workloads & SPIFFE', icon: Server },
            { id: 'policies', label: 'Zero-Trust Policies', icon: Lock },
            { id: 'simulator', label: 'Dry-Run Simulator', icon: Play },
            { id: 'team', label: 'Team & Organization', icon: Users },
            { id: 'security', label: 'Security Telemetry', icon: AlertTriangle },
            { id: 'audit', label: 'Compliance Audit', icon: FileText },
            { id: 'licensing', label: 'Plans & Quotas', icon: Building },
          ].map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id as any)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '12px',
                  padding: '10px 14px',
                  borderRadius: '6px',
                  border: 'none',
                  backgroundColor: isActive ? '#1e293b' : 'transparent',
                  color: isActive ? '#38bdf8' : '#94a3b8',
                  fontWeight: isActive ? 600 : 500,
                  fontSize: '14px',
                  cursor: 'pointer',
                  textAlign: 'left',
                }}
              >
                <Icon style={{ width: '18px', height: '18px' }} />
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Footer status */}
        <div style={{ padding: '16px', borderTop: '1px solid #1e293b', fontSize: '12px', color: '#64748b' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: healthStatus.includes('Operational') ? '#22c55e' : '#eab308' }} />
            <span style={{ color: '#cbd5e1' }}>{healthStatus}</span>
          </div>
          <div>Env: {currentEnv?.name || 'Connecting...'}</div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        {/* Header Bar */}
        <header style={{ height: '64px', borderBottom: '1px solid #1e293b', backgroundColor: '#0b1120', display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '0 24px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
            <span style={{ fontSize: '13px', color: '#94a3b8' }}>Org:</span>
            <span style={{ fontWeight: 600, color: '#f1f5f9', fontSize: '13px' }}>
              {currentOrg ? `${currentOrg.name}` : 'Connecting...'}
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '3px 8px', borderRadius: '6px', backgroundColor: '#1e293b', border: '1px solid #334155' }}>
              <span style={{ fontSize: '11px', color: '#94a3b8' }}>Env:</span>
              <select
                value={currentEnv?.id || ''}
                onChange={(e) => handleSwitchEnvironment(e.target.value)}
                style={{
                  backgroundColor: '#090d16',
                  color: '#38bdf8',
                  border: '1px solid #334155',
                  borderRadius: '4px',
                  padding: '2px 8px',
                  fontSize: '11px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  outline: 'none'
                }}
                title="Switch Active Environment (Trust Domain Isolation)"
              >
                {environments.map((e) => (
                  <option key={e.id} value={e.id} style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>
                    🌐 {e.name}
                  </option>
                ))}
              </select>
              {canManageEnvironments && (
                <button
                  onClick={() => { setEnvError(null); setIsEnvModalOpen(true); }}
                  title="Create new isolated environment"
                  style={{
                    backgroundColor: '#0284c7',
                    color: '#fff',
                    border: 'none',
                    borderRadius: '4px',
                    padding: '2px 6px',
                    fontSize: '11px',
                    fontWeight: 600,
                    cursor: 'pointer'
                  }}
                >
                  + New
                </button>
              )}
              {canManageEnvironments && environments.length > 1 && currentEnv && (
                <button
                  onClick={() => handleDeleteEnvironment(currentEnv.id)}
                  title={`Delete environment "${currentEnv.name}"`}
                  style={{
                    backgroundColor: 'transparent',
                    color: '#ef4444',
                    border: 'none',
                    padding: '2px 4px',
                    display: 'flex',
                    alignItems: 'center',
                    cursor: 'pointer'
                  }}
                >
                  <Trash2 style={{ width: '13px', height: '13px' }} />
                </button>
              )}
            </div>
            <span style={{ fontSize: '11px', color: '#94a3b8' }}>Trust Domain:</span>
            <span style={{ fontFamily: 'monospace', backgroundColor: '#1e293b', padding: '3px 8px', borderRadius: '4px', fontSize: '11px', color: '#38bdf8' }}>
              {currentEnv?.trust_domain || 'prod.acme.securemesh'}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <button
              onClick={() => { if (currentEnv) refreshData(currentEnv.id); }}
              style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '6px 12px', borderRadius: '6px', border: '1px solid #334155', backgroundColor: '#1e293b', color: '#e2e8f0', fontSize: '13px', cursor: 'pointer' }}
            >
              <RefreshCw style={{ width: '14px', height: '14px' }} />
              Refresh
            </button>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '4px 10px', borderRadius: '8px', backgroundColor: '#1e293b', border: '1px solid #334155' }}>
              <UserIcon style={{ width: '14px', height: '14px', color: '#38bdf8' }} />
              <span style={{ fontSize: '13px', color: '#f1f5f9', fontWeight: 500 }}>{currentUser.full_name || currentUser.email}</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', marginLeft: '4px' }}>
                <span style={{ fontSize: '11px', color: '#94a3b8' }}>Role:</span>
                <select
                  value={currentUserRole}
                  onChange={(e) => handleSwitchRole(e.target.value)}
                  style={{
                    backgroundColor: '#0284c7',
                    color: '#ffffff',
                    border: 'none',
                    borderRadius: '6px',
                    padding: '3px 8px',
                    fontSize: '11px',
                    fontWeight: 600,
                    cursor: 'pointer',
                    outline: 'none'
                  }}
                  title="Switch Active Session Role (Separation of Duties Testing)"
                >
                  <option value="org_admin" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>⚙️ Org Admin</option>
                  <option value="security_admin" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>🛡️ Security Admin</option>
                  <option value="policy_approver" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>⚖️ Policy Approver</option>
                  <option value="auditor" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>📋 Auditor</option>
                  <option value="org_owner" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>👑 Org Owner</option>
                  <option value="platform_admin" style={{ backgroundColor: '#0f172a', color: '#f8fafc' }}>⚡ Platform Admin</option>
                </select>
              </div>
            </div>
            <button
              onClick={handleLogout}
              title="Sign Out"
              style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '6px 12px', borderRadius: '6px', border: '1px solid #7f1d1d', backgroundColor: '#450a0a', color: '#fca5a5', fontSize: '13px', cursor: 'pointer', fontWeight: 500 }}
            >
              <LogOut style={{ width: '14px', height: '14px' }} />
              Sign Out
            </button>
          </div>
        </header>

        {/* Content Body */}
        <div style={{ padding: '24px', overflowY: 'auto', flex: 1 }}>
          {/* Notifications */}
          {errorMsg && (
            <div style={{ padding: '12px 16px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '6px', color: '#fca5a5', marginBottom: '20px', fontSize: '14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>{errorMsg}</span>
              <button onClick={() => setErrorMsg(null)} style={{ background: 'none', border: 'none', color: '#fca5a5', cursor: 'pointer' }}><X style={{ width: '16px', height: '16px' }} /></button>
            </div>
          )}
          {successMsg && (
            <div style={{ padding: '12px 16px', backgroundColor: '#064e3b', border: '1px solid #059669', borderRadius: '6px', color: '#a7f3d0', marginBottom: '20px', fontSize: '14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>{successMsg}</span>
              <button onClick={() => setSuccessMsg(null)} style={{ background: 'none', border: 'none', color: '#a7f3d0', cursor: 'pointer' }}><X style={{ width: '16px', height: '16px' }} /></button>
            </div>
          )}

          {/* TAB 1: OVERVIEW */}
          {activeTab === 'overview' && (
            <div>
              <h1 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '20px' }}>Security & Workload Overview</h1>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '16px', marginBottom: '24px' }}>
                {[
                  { label: 'Protected Workloads', val: workloads.length, sub: 'Cryptographically Attested' },
                  { label: 'Live Node Agents', val: `${workloads.filter(isWorkloadOnline).length} / ${workloads.length}`, sub: 'Active Heartbeats' },
                  { label: 'Active Policies', val: policies.length, sub: 'Default-Deny Enforced' },
                  { label: 'Security Decisions', val: securityEvents.length, sub: 'Evaluated by Sidecars' },
                  { label: 'Audit Records', val: auditEvents.length, sub: 'Append-Only Ledger' },
                ].map((stat, idx) => (
                  <div key={idx} style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '20px' }}>
                    <div style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>{stat.label}</div>
                    <div style={{ fontSize: '28px', fontWeight: 700, color: '#f8fafc' }}>{stat.val}</div>
                    <div style={{ fontSize: '11px', color: '#38bdf8', marginTop: '4px' }}>{stat.sub}</div>
                  </div>
                ))}
              </div>

              {/* Zero-Trust Guarantee Card */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '20px', marginBottom: '24px' }}>
                <h3 style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Shield style={{ color: '#22c55e', width: '20px', height: '20px' }} />
                  Zero-Trust Guarantee & Fail-Safe Architecture
                </h3>
                <p style={{ fontSize: '14px', color: '#94a3b8', lineHeight: 1.6 }}>
                  SecureMesh enforces strict <strong>TLS 1.3 Mutual Authentication (mTLS)</strong> with kernel-attested SPIFFE IDs. 
                  All inter-service traffic defaults to <strong>DENY</strong> unless an explicit, compiled policy permits the specific method, path, and port. 
                  Data-plane sidecars operate independently and maintain policy enforcement even during total control plane network partitions.
                </p>
              </div>

              {/* Sprint 2: RBAC & Four-Eyes Principle Matrix */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '20px', marginBottom: '24px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                  <h3 style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc', margin: 0, display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Lock style={{ color: '#38bdf8', width: '18px', height: '18px' }} />
                    Active RBAC Session & Separation of Duties Matrix
                  </h3>
                  <span style={{ fontSize: '12px', padding: '3px 10px', borderRadius: '12px', backgroundColor: '#1e293b', border: '1px solid #334155', color: '#94a3b8' }}>
                    Active Role: <strong style={{ color: '#38bdf8' }}>{currentUserRole}</strong>
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '12px', marginBottom: '14px' }}>
                  <div style={{ backgroundColor: '#090d16', border: '1px solid #1e293b', borderRadius: '6px', padding: '12px' }}>
                    <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '4px' }}>Workload Registration</div>
                    <div style={{ fontSize: '13px', fontWeight: 600, color: canWriteWorkloads ? '#4ade80' : '#ef4444' }}>
                      {canWriteWorkloads ? '✓ Authorized' : '✕ Restricted'}
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                      {canWriteWorkloads ? 'workload:write granted' : 'Read-only access'}
                    </div>
                  </div>
                  <div style={{ backgroundColor: '#090d16', border: '1px solid #1e293b', borderRadius: '6px', padding: '12px' }}>
                    <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '4px' }}>Policy Authoring (Drafts)</div>
                    <div style={{ fontSize: '13px', fontWeight: 600, color: canWritePolicies ? '#4ade80' : '#ef4444' }}>
                      {canWritePolicies ? '✓ Authorized' : '✕ Restricted'}
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                      {canWritePolicies ? 'policy:write granted' : 'Dual-control guard'}
                    </div>
                  </div>
                  <div style={{ backgroundColor: '#090d16', border: '1px solid #1e293b', borderRadius: '6px', padding: '12px' }}>
                    <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '4px' }}>Deploy & Rollback (xDS)</div>
                    <div style={{ fontSize: '13px', fontWeight: 600, color: canDeployPolicies ? '#4ade80' : '#f59e0b' }}>
                      {canDeployPolicies ? '✓ Authorized' : '✕ Restricted'}
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                      {canDeployPolicies ? 'policy:deploy granted' : 'Requires Policy Approver'}
                    </div>
                  </div>
                  <div style={{ backgroundColor: '#090d16', border: '1px solid #1e293b', borderRadius: '6px', padding: '12px' }}>
                    <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '4px' }}>Audit & Telemetry</div>
                    <div style={{ fontSize: '13px', fontWeight: 600, color: '#4ade80' }}>
                      ✓ Authorized
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                      audit:read & telemetry:read
                    </div>
                  </div>
                </div>
                <div style={{ fontSize: '12px', color: '#94a3b8', backgroundColor: '#090d16', borderRadius: '6px', padding: '10px 14px', borderLeft: '3px solid #38bdf8' }}>
                  <strong>Four-Eyes Dual Control:</strong> To eliminate unauthorized production policy changes, 
                  <code style={{ color: '#38bdf8', padding: '1px 4px' }}>security_admin</code> can author policies and test them in the dry-run simulator, 
                  while only <code style={{ color: '#38bdf8', padding: '1px 4px' }}>policy_approver</code> has deployment privileges. 
                  Use the role switcher in the header to simulate each persona live.
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: WORKLOADS */}
          {activeTab === 'workloads' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                <div>
                  <h1 style={{ fontSize: '24px', fontWeight: 700 }}>Workload Inventory</h1>
                  <p style={{ fontSize: '13px', color: '#94a3b8' }}>Cryptographic SPIFFE identities registered in trust domain {currentEnv?.trust_domain}</p>
                </div>
                <button
                  disabled={!canWriteWorkloads}
                  onClick={() => {
                    if (!canWriteWorkloads) return;
                    setWorkloadError(null);
                    setIsWorkloadModalOpen(true);
                  }}
                  title={!canWriteWorkloads ? "Requires Security Admin or Org Admin role (Separation of Duties)" : "Register Workload"}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    backgroundColor: canWriteWorkloads ? '#0284c7' : '#334155',
                    color: canWriteWorkloads ? '#fff' : '#94a3b8',
                    border: 'none',
                    borderRadius: '6px',
                    padding: '8px 16px',
                    fontWeight: 600,
                    cursor: canWriteWorkloads ? 'pointer' : 'not-allowed',
                    fontSize: '14px',
                    opacity: canWriteWorkloads ? 1 : 0.6
                  }}
                >
                  <PlusCircle style={{ width: '16px', height: '16px' }} />
                  Register Workload
                </button>
              </div>

              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', overflow: 'hidden' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8' }}>
                      <th style={{ padding: '12px 16px' }}>Service Name</th>
                      <th style={{ padding: '12px 16px' }}>Verifiable SPIFFE ID</th>
                      <th style={{ padding: '12px 16px' }}>Agent Health</th>
                      <th style={{ padding: '12px 16px' }}>Last Heartbeat</th>
                      <th style={{ padding: '12px 16px' }}>Active Envoy Config</th>
                    </tr>
                  </thead>
                  <tbody>
                    {workloads.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
                          No workloads registered yet. Click "+ Register Workload" above to register your first service.
                        </td>
                      </tr>
                    ) : (
                      workloads.map((w) => {
                        const online = isWorkloadOnline(w);
                        const hasHeartbeat = !!w.last_heartbeat;
                        return (
                          <tr key={w.id} style={{ borderBottom: '1px solid #1e293b' }}>
                            <td style={{ padding: '12px 16px', fontWeight: 600, color: '#f8fafc' }}>{w.name}</td>
                            <td style={{ padding: '12px 16px', fontFamily: 'monospace', color: '#38bdf8' }}>{w.spiffe_id}</td>
                            <td style={{ padding: '12px 16px' }}>
                              {online ? (
                                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '3px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, backgroundColor: '#064e3b', color: '#34d399' }}>
                                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: '#34d399' }} />
                                  ONLINE
                                </span>
                              ) : hasHeartbeat ? (
                                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '3px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, backgroundColor: '#450a0a', color: '#f87171' }}>
                                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: '#f87171' }} />
                                  OFFLINE
                                </span>
                              ) : (
                                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '3px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, backgroundColor: '#422006', color: '#facc15' }}>
                                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: '#facc15' }} />
                                  PENDING
                                </span>
                              )}
                            </td>
                            <td style={{ padding: '12px 16px', color: '#94a3b8', fontSize: '12px' }}>
                              {formatHeartbeat(w)}
                            </td>
                            <td style={{ padding: '12px 16px', color: '#94a3b8' }}>
                              <span style={{ padding: '2px 6px', borderRadius: '4px', backgroundColor: '#1e293b', fontFamily: 'monospace', fontSize: '12px', color: '#e2e8f0' }}>
                                {w.active_config_version || 'v1.0 (Synced)'}
                              </span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 3: POLICIES */}
          {activeTab === 'policies' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                <div>
                  <h1 style={{ fontSize: '24px', fontWeight: 700 }}>Zero-Trust Policies</h1>
                  <p style={{ fontSize: '13px', color: '#94a3b8' }}>Declarative communication authorization rules with Envoy xDS compilation</p>
                </div>
                <button
                  disabled={!canWritePolicies}
                  onClick={() => {
                    if (!canWritePolicies) return;
                    setPolicyError(null);
                    setIsPolicyModalOpen(true);
                  }}
                  title={!canWritePolicies ? "Requires Security Admin or Org Admin role (Separation of Duties: Policy Approver/Auditor cannot author policies)" : "Create Policy Draft"}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    backgroundColor: canWritePolicies ? '#0284c7' : '#334155',
                    color: canWritePolicies ? '#fff' : '#94a3b8',
                    border: 'none',
                    borderRadius: '6px',
                    padding: '8px 16px',
                    fontWeight: 600,
                    cursor: canWritePolicies ? 'pointer' : 'not-allowed',
                    fontSize: '14px',
                    opacity: canWritePolicies ? 1 : 0.6
                  }}
                >
                  <PlusCircle style={{ width: '16px', height: '16px' }} />
                  Create Policy Draft
                </button>
              </div>

              {policies.length === 0 ? (
                <div style={{ padding: '40px', textAlign: 'center', backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', color: '#64748b' }}>
                  <p style={{ marginBottom: '12px', fontSize: '15px' }}>No policies created yet.</p>
                  <button
                    disabled={!canWritePolicies}
                    onClick={() => { if (canWritePolicies) setIsPolicyModalOpen(true); }}
                    title={!canWritePolicies ? "Requires Security Admin or Org Admin role" : "Create Policy Draft"}
                    style={{
                      backgroundColor: canWritePolicies ? '#0284c7' : '#334155',
                      color: canWritePolicies ? '#fff' : '#94a3b8',
                      border: 'none',
                      borderRadius: '6px',
                      padding: '8px 16px',
                      fontWeight: 600,
                      cursor: canWritePolicies ? 'pointer' : 'not-allowed',
                      fontSize: '13px',
                      opacity: canWritePolicies ? 1 : 0.6
                    }}
                  >
                    + Create Your First Policy
                  </button>
                </div>
              ) : (
                policies.map((p) => (
                  <div key={p.id} style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '20px', marginBottom: '16px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                      <div>
                        <span style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc' }}>{p.name}</span>
                        <span style={{ marginLeft: '12px', padding: '2px 8px', borderRadius: '10px', fontSize: '11px', backgroundColor: '#1e293b', color: '#38bdf8' }}>
                          Version {p.current_version}
                        </span>
                        <span style={{
                          marginLeft: '8px',
                          padding: '2px 8px',
                          borderRadius: '10px',
                          fontSize: '11px',
                          backgroundColor: p.status === 'deployed' ? '#064e3b' : p.status === 'rolled_back' ? '#78350f' : '#312e81',
                          color: p.status === 'deployed' ? '#34d399' : p.status === 'rolled_back' ? '#fbbf24' : '#818cf8'
                        }}>
                          {p.status.toUpperCase()}
                        </span>
                      </div>
                      <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                        <button
                          onClick={() => openVersionHistoryModal(p)}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '5px',
                            backgroundColor: '#1e293b',
                            color: '#38bdf8',
                            border: '1px solid #334155',
                            borderRadius: '4px',
                            padding: '6px 12px',
                            fontSize: '12px',
                            fontWeight: 600,
                            cursor: 'pointer'
                          }}
                        >
                          <History style={{ width: '13px', height: '13px' }} />
                          Versions & xDS
                        </button>
                        {canWritePolicies && (
                          <button
                            onClick={() => openEditPolicyModal(p)}
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              gap: '5px',
                              backgroundColor: '#1e293b',
                              color: '#cbd5e1',
                              border: '1px solid #334155',
                              borderRadius: '4px',
                              padding: '6px 12px',
                              fontSize: '12px',
                              fontWeight: 600,
                              cursor: 'pointer'
                            }}
                          >
                            <Edit3 style={{ width: '13px', height: '13px' }} />
                            Edit Rules
                          </button>
                        )}
                        <button
                          disabled={!canDeployPolicies}
                          onClick={() => { if (canDeployPolicies) handleDeployPolicy(p.id); }}
                          title={!canDeployPolicies ? "Requires Policy Approver role — Four-Eyes Separation of Duties prevents Security Admins from deploying policies directly" : "Compile & Deploy to Envoy xDS"}
                          style={{
                            backgroundColor: canDeployPolicies ? '#059669' : '#1e293b',
                            color: canDeployPolicies ? '#fff' : '#64748b',
                            border: canDeployPolicies ? 'none' : '1px solid #334155',
                            borderRadius: '4px',
                            padding: '6px 12px',
                            fontSize: '12px',
                            fontWeight: 600,
                            cursor: canDeployPolicies ? 'pointer' : 'not-allowed',
                            opacity: canDeployPolicies ? 1 : 0.6
                          }}
                        >
                          Deploy (xDS)
                        </button>
                        <button
                          disabled={!canDeployPolicies}
                          onClick={() => { if (canDeployPolicies) handleRollbackPolicy(p.id); }}
                          title={!canDeployPolicies ? "Requires Policy Approver role (Four-Eyes Principle)" : "Rollback to Previous Version"}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '4px',
                            backgroundColor: canDeployPolicies ? '#475569' : '#1e293b',
                            color: canDeployPolicies ? '#fff' : '#64748b',
                            border: canDeployPolicies ? 'none' : '1px solid #334155',
                            borderRadius: '4px',
                            padding: '6px 12px',
                            fontSize: '12px',
                            fontWeight: 600,
                            cursor: canDeployPolicies ? 'pointer' : 'not-allowed',
                            opacity: canDeployPolicies ? 1 : 0.6
                          }}
                        >
                          <RotateCcw style={{ width: '12px', height: '12px' }} />
                          Rollback
                        </button>
                      </div>
                    </div>

                    <div style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '12px' }}>{p.description}</div>

                    <div style={{ backgroundColor: '#090d16', borderRadius: '6px', padding: '12px' }}>
                      <div style={{ fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '8px' }}>Active Rules ({p.rules.length}):</div>
                      {p.rules.map((r, rIdx) => (
                        <div key={rIdx} style={{ fontSize: '12px', fontFamily: 'monospace', color: '#38bdf8', marginBottom: '4px' }}>
                          [{r.action}] {r.source_spiffe_id} &rarr; {r.destination_spiffe_id} ({r.methods?.join(', ')} {r.paths?.join(', ')})
                        </div>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* TAB 4: SIMULATOR */}
          {activeTab === 'simulator' && (
            <div>
              <h1 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '8px' }}>Dry-Run Policy Simulator</h1>
              <p style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '20px' }}>
                Evaluate authorization decisions before deploying policies. Test against zero-trust default-deny invariants.
              </p>

              {policies.length > 0 && (
                <div style={{ marginBottom: '16px' }}>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Select Target Policy to Simulate Against:</label>
                  <select
                    value={selectedPolicyId}
                    onChange={(e) => setSelectedPolicyId(e.target.value)}
                    style={{ width: '100%', maxWidth: '400px', padding: '8px 12px', backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                  >
                    {policies.map((p) => (
                      <option key={p.id} value={p.id}>{p.name} (Version {p.current_version})</option>
                    ))}
                  </select>
                </div>
              )}

              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '20px', marginBottom: '24px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginBottom: '16px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Caller SPIFFE ID (Source)</label>
                    <input
                      value={simSource}
                      onChange={(e) => setSimSource(e.target.value)}
                      placeholder="spiffe://domain/ns/prod/sa/order-service"
                      style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px', fontFamily: 'monospace' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Destination SPIFFE ID</label>
                    <input
                      value={simDest}
                      onChange={(e) => setSimDest(e.target.value)}
                      placeholder="spiffe://domain/ns/prod/sa/payment-service"
                      style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px', fontFamily: 'monospace' }}
                    />
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '120px 1fr', gap: '16px', marginBottom: '20px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>HTTP Method</label>
                    <select
                      value={simMethod}
                      onChange={(e) => setSimMethod(e.target.value)}
                      style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                    >
                      <option value="POST">POST</option>
                      <option value="GET">GET</option>
                      <option value="PUT">PUT</option>
                      <option value="DELETE">DELETE</option>
                      <option value="PATCH">PATCH</option>
                    </select>
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>URI Path</label>
                    <input
                      value={simPath}
                      onChange={(e) => setSimPath(e.target.value)}
                      placeholder="/v1/charges"
                      style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                    />
                  </div>
                </div>

                <button
                  onClick={handleRunSimulation}
                  style={{ display: 'flex', alignItems: 'center', gap: '8px', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '6px', padding: '10px 20px', fontWeight: 600, cursor: 'pointer', fontSize: '14px' }}
                >
                  <Play style={{ width: '16px', height: '16px' }} />
                  Evaluate Request Verdict
                </button>
              </div>

              {simResult && (
                <div style={{ 
                  backgroundColor: simResult.allowed ? '#064e3b' : '#450a0a', 
                  border: `1px solid ${simResult.allowed ? '#059669' : '#dc2626'}`, 
                  borderRadius: '8px', 
                  padding: '20px' 
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
                    {simResult.allowed ? (
                      <CheckCircle style={{ color: '#34d399', width: '24px', height: '24px' }} />
                    ) : (
                      <AlertTriangle style={{ color: '#f87171', width: '24px', height: '24px' }} />
                    )}
                    <span style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>
                      DECISION: {simResult.decision}
                    </span>
                  </div>
                  <div style={{ fontSize: '14px', color: '#f1f5f9', marginTop: '6px' }}>
                    {simResult.explanation}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 5: TEAM & ORGANIZATION (Sprint 3) */}
          {activeTab === 'team' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                <div>
                  <h1 style={{ fontSize: '24px', fontWeight: 700 }}>Team & Organization Management</h1>
                  <p style={{ fontSize: '13px', color: '#94a3b8' }}>
                    Assign enterprise RBAC roles, enforce Four-Eyes dual control separation of duties, and manage secure invitation tokens
                  </p>
                </div>
                <button
                  disabled={!canManageTeam}
                  onClick={() => {
                    if (!canManageTeam) return;
                    setInviteError(null);
                    setIsInviteModalOpen(true);
                  }}
                  title={!canManageTeam ? "Requires Organization Administrator or Owner role" : "Invite Teammate"}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    backgroundColor: canManageTeam ? '#0284c7' : '#334155',
                    color: canManageTeam ? '#fff' : '#94a3b8',
                    border: 'none',
                    borderRadius: '6px',
                    padding: '8px 16px',
                    fontWeight: 600,
                    cursor: canManageTeam ? 'pointer' : 'not-allowed',
                    fontSize: '14px',
                    opacity: canManageTeam ? 1 : 0.6
                  }}
                >
                  <UserPlus style={{ width: '16px', height: '16px' }} />
                  Invite Teammate
                </button>
              </div>

              {/* Stats overview */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px', marginBottom: '24px' }}>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '18px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Active Teammates</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc' }}>{members.length}</div>
                  <div style={{ fontSize: '11px', color: '#38bdf8', marginTop: '2px' }}>Enterprise RBAC Enforced</div>
                </div>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '18px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Pending Invitations</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc' }}>{invitations.filter(i => i.status === 'pending').length}</div>
                  <div style={{ fontSize: '11px', color: '#eab308', marginTop: '2px' }}>7-day Cryptographic Expiry</div>
                </div>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '18px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Four-Eyes Separation of Duties</div>
                  <div style={{ fontSize: '16px', fontWeight: 700, color: '#22c55e', marginTop: '4px' }}>Active & Compliant</div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Authoring vs. Deployment Dual Control</div>
                </div>
              </div>

              {/* Members Table */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', overflow: 'hidden', marginBottom: '32px' }}>
                <div style={{ padding: '16px 20px', borderBottom: '1px solid #1e293b', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Users style={{ color: '#38bdf8', width: '18px', height: '18px' }} />
                  <h3 style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc', margin: 0 }}>Active Organization Teammates</h3>
                </div>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8' }}>
                      <th style={{ padding: '12px 16px' }}>Teammate</th>
                      <th style={{ padding: '12px 16px' }}>Assigned RBAC Role</th>
                      <th style={{ padding: '12px 16px' }}>Status</th>
                      <th style={{ padding: '12px 16px' }}>Joined</th>
                      <th style={{ padding: '12px 16px', textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {members.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
                          Loading organization members...
                        </td>
                      </tr>
                    ) : (
                      members.map((m) => {
                        const isSelf = m.user_id === currentUser?.id;
                        return (
                          <tr key={m.id} style={{ borderBottom: '1px solid #1e293b' }}>
                            <td style={{ padding: '12px 16px' }}>
                              <div style={{ fontWeight: 600, color: '#f8fafc' }}>
                                {m.full_name || 'Teammate'}
                                {isSelf && (
                                  <span style={{ marginLeft: '8px', fontSize: '10px', padding: '1px 6px', borderRadius: '10px', backgroundColor: '#1e293b', color: '#38bdf8' }}>
                                    You
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '12px', color: '#94a3b8' }}>{m.email}</div>
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              {canManageTeam ? (
                                <select
                                  value={m.role_id}
                                  onChange={(e) => handleUpdateMemberRole(m.user_id, e.target.value)}
                                  style={{
                                    backgroundColor: '#090d16',
                                    color: '#38bdf8',
                                    border: '1px solid #334155',
                                    borderRadius: '4px',
                                    padding: '4px 8px',
                                    fontSize: '12px',
                                    fontWeight: 500,
                                    cursor: 'pointer'
                                  }}
                                >
                                  <option value="org_owner">👑 Org Owner</option>
                                  <option value="org_admin">⚙️ Org Admin</option>
                                  <option value="security_admin">🛡️ Security Admin</option>
                                  <option value="policy_approver">⚖️ Policy Approver</option>
                                  <option value="auditor">📋 Compliance Auditor</option>
                                  <option value="support_operator">🎧 Support Operator</option>
                                  <option value="billing_admin">💳 Billing Admin</option>
                                </select>
                              ) : (
                                <span style={{ padding: '3px 8px', borderRadius: '10px', fontSize: '11px', backgroundColor: '#1e293b', color: '#38bdf8', fontWeight: 600 }}>
                                  {m.role_id}
                                </span>
                              )}
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: '#34d399' }}>
                                <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: '#22c55e' }} />
                                Active
                              </span>
                            </td>
                            <td style={{ padding: '12px 16px', color: '#94a3b8', fontSize: '12px' }}>
                              {new Date(m.joined_at).toLocaleDateString()}
                            </td>
                            <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                              {canManageTeam && !isSelf && (
                                <button
                                  onClick={() => handleRemoveMember(m.user_id, m.email)}
                                  title="Remove teammate from organization"
                                  style={{
                                    background: 'none',
                                    border: 'none',
                                    color: '#ef4444',
                                    cursor: 'pointer',
                                    padding: '4px 8px',
                                    borderRadius: '4px'
                                  }}
                                >
                                  <Trash2 style={{ width: '15px', height: '15px' }} />
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Pending Invitations Table */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', overflow: 'hidden' }}>
                <div style={{ padding: '16px 20px', borderBottom: '1px solid #1e293b', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Mail style={{ color: '#eab308', width: '18px', height: '18px' }} />
                  <h3 style={{ fontSize: '16px', fontWeight: 600, color: '#f8fafc', margin: 0 }}>Pending Invitations</h3>
                </div>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8' }}>
                      <th style={{ padding: '12px 16px' }}>Invitee Email</th>
                      <th style={{ padding: '12px 16px' }}>Assigned Role</th>
                      <th style={{ padding: '12px 16px' }}>Sent Date</th>
                      <th style={{ padding: '12px 16px' }}>Expires</th>
                      <th style={{ padding: '12px 16px' }}>Status</th>
                      <th style={{ padding: '12px 16px', textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {invitations.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
                          No pending invitations. Click "+ Invite Teammate" to invite collaborators.
                        </td>
                      </tr>
                    ) : (
                      invitations.map((inv) => (
                        <tr key={inv.id} style={{ borderBottom: '1px solid #1e293b' }}>
                          <td style={{ padding: '12px 16px', fontWeight: 500, color: '#f8fafc' }}>
                            {inv.email}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span style={{ padding: '2px 8px', borderRadius: '10px', fontSize: '11px', backgroundColor: '#1e293b', color: '#38bdf8', fontWeight: 600 }}>
                              {inv.role_id}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px', color: '#94a3b8', fontSize: '12px' }}>
                            {new Date(inv.created_at).toLocaleDateString()}
                          </td>
                          <td style={{ padding: '12px 16px', color: '#94a3b8', fontSize: '12px' }}>
                            {new Date(inv.expires_at).toLocaleDateString()}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span style={{ 
                              padding: '2px 8px', 
                              borderRadius: '10px', 
                              fontSize: '11px', 
                              fontWeight: 600,
                              backgroundColor: inv.status === 'pending' ? '#422006' : '#1e293b', 
                              color: inv.status === 'pending' ? '#facc15' : '#94a3b8' 
                            }}>
                              {inv.status.toUpperCase()}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', gap: '8px' }}>
                              {inv.status === 'pending' && (
                                <>
                                  <button
                                    onClick={() => handleCopyInviteLink(inv.token)}
                                    title="Copy acceptance link"
                                    style={{
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      backgroundColor: '#1e293b',
                                      color: copiedToken === inv.token ? '#34d399' : '#cbd5e1',
                                      border: '1px solid #334155',
                                      borderRadius: '4px',
                                      padding: '4px 8px',
                                      fontSize: '11px',
                                      cursor: 'pointer'
                                    }}
                                  >
                                    {copiedToken === inv.token ? <Check style={{ width: '12px', height: '12px' }} /> : <Copy style={{ width: '12px', height: '12px' }} />}
                                    {copiedToken === inv.token ? 'Copied' : 'Copy Link'}
                                  </button>
                                  {canManageTeam && (
                                    <button
                                      onClick={() => handleRevokeInvite(inv.id)}
                                      title="Revoke invitation"
                                      style={{
                                        backgroundColor: '#450a0a',
                                        color: '#fca5a5',
                                        border: '1px solid #7f1d1d',
                                        borderRadius: '4px',
                                        padding: '4px 8px',
                                        fontSize: '11px',
                                        cursor: 'pointer'
                                      }}
                                    >
                                      Revoke
                                    </button>
                                  )}
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 5: SECURITY TELEMETRY */}
          {activeTab === 'security' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
                <div>
                  <h1 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '4px' }}>Security Telemetry Events</h1>
                  <p style={{ fontSize: '13px', color: '#94a3b8' }}>Real-time proxy enforcement decisions, threat rejections, and anomalous SPIFFE connection attempts</p>
                </div>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    onClick={openWebhookModal}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '8px 14px',
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      color: '#38bdf8',
                      fontSize: '13px',
                      fontWeight: 600,
                      cursor: 'pointer'
                    }}
                  >
                    <Bell style={{ width: '15px', height: '15px' }} />
                    SIEM Alert Webhook
                  </button>
                  <button
                    onClick={() => currentEnv && refreshData(currentEnv.id)}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '8px 14px',
                      backgroundColor: '#0284c7',
                      border: 'none',
                      borderRadius: '6px',
                      color: '#ffffff',
                      fontSize: '13px',
                      fontWeight: 600,
                      cursor: 'pointer'
                    }}
                  >
                    <RefreshCw style={{ width: '14px', height: '14px' }} />
                    Refresh Feed
                  </button>
                </div>
              </div>

              {/* KPI Summary Cards */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px', marginBottom: '20px' }}>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Total Ingress Decisions</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#f8fafc' }}>{securityStats?.total_events ?? securityEvents.length}</div>
                  <div style={{ fontSize: '11px', color: '#38bdf8', marginTop: '4px' }}>Telemetry events logged</div>
                </div>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Allowed Traffic</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#34d399' }}>{securityStats?.permitted_count ?? 0}</div>
                  <div style={{ fontSize: '11px', color: '#34d399', marginTop: '4px' }}>{securityStats?.allowed_percentage ?? 100}% compliance rate</div>
                </div>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Threats Blocked</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#f87171' }}>{securityStats?.denied_count ?? 0}</div>
                  <div style={{ fontSize: '11px', color: '#fca5a5', marginTop: '4px' }}>Unauthorized / Expired certs</div>
                </div>
                <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>Critical Alerts</div>
                  <div style={{ fontSize: '24px', fontWeight: 700, color: '#eab308' }}>{securityStats?.critical_alerts ?? 0}</div>
                  <div style={{ fontSize: '11px', color: '#fde047', marginTop: '4px' }}>SIEM forwardable alerts</div>
                </div>
              </div>

              {/* Filtering Controls */}
              <div style={{ display: 'flex', gap: '12px', alignItems: 'center', marginBottom: '16px', backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '12px 16px' }}>
                <Filter style={{ width: '16px', height: '16px', color: '#94a3b8' }} />
                <span style={{ fontSize: '12px', fontWeight: 600, color: '#cbd5e1' }}>Filter Decisions:</span>
                <select
                  value={filterDecision}
                  onChange={(e) => setFilterDecision(e.target.value)}
                  style={{ backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', padding: '6px 10px', fontSize: '12px' }}
                >
                  <option value="ALL">All Decisions</option>
                  <option value="PERMITTED">PERMITTED</option>
                  <option value="DENIED_UNAUTHORIZED">DENIED_UNAUTHORIZED</option>
                  <option value="DENIED_EXPIRED_CERT">DENIED_EXPIRED_CERT</option>
                  <option value="RATE_LIMITED">RATE_LIMITED</option>
                </select>

                <span style={{ fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginLeft: '8px' }}>Severity:</span>
                <select
                  value={filterSeverity}
                  onChange={(e) => setFilterSeverity(e.target.value)}
                  style={{ backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', padding: '6px 10px', fontSize: '12px' }}
                >
                  <option value="ALL">All Severities</option>
                  <option value="INFO">INFO</option>
                  <option value="WARNING">WARNING</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>

                <input
                  type="text"
                  placeholder="Filter by caller SPIFFE identity..."
                  value={filterSourceQuery}
                  onChange={(e) => setFilterSourceQuery(e.target.value)}
                  style={{ flex: 1, backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', padding: '6px 12px', fontSize: '12px', fontFamily: 'monospace' }}
                />
              </div>

              {/* Security Events Table */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', overflow: 'hidden' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8' }}>
                      <th style={{ padding: '12px 16px' }}>Timestamp</th>
                      <th style={{ padding: '12px 16px' }}>Decision</th>
                      <th style={{ padding: '12px 16px' }}>Severity</th>
                      <th style={{ padding: '12px 16px' }}>Source SPIFFE ID</th>
                      <th style={{ padding: '12px 16px' }}>Destination SPIFFE ID</th>
                      <th style={{ padding: '12px 16px' }}>Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {securityEvents
                      .filter((ev) => {
                        if (filterDecision !== 'ALL' && ev.decision !== filterDecision) return false;
                        if (filterSeverity !== 'ALL' && ev.severity !== filterSeverity) return false;
                        if (filterSourceQuery && !ev.source_identity.toLowerCase().includes(filterSourceQuery.toLowerCase())) return false;
                        return true;
                      })
                      .map((ev) => (
                        <tr key={ev.id} style={{ borderBottom: '1px solid #1e293b' }}>
                          <td style={{ padding: '12px 16px', color: '#94a3b8' }}>{new Date(ev.timestamp).toLocaleTimeString()}</td>
                          <td style={{ padding: '12px 16px' }}>
                            <span style={{ 
                              padding: '2px 8px', 
                              borderRadius: '10px', 
                              fontSize: '11px', 
                              fontWeight: 600, 
                              backgroundColor: ev.decision === 'PERMITTED' ? '#064e3b' : '#450a0a',
                              color: ev.decision === 'PERMITTED' ? '#34d399' : '#f87171' 
                            }}>
                              {ev.decision}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span style={{
                              padding: '2px 8px',
                              borderRadius: '10px',
                              fontSize: '10px',
                              fontWeight: 700,
                              backgroundColor: ev.severity === 'CRITICAL' ? '#450a0a' : ev.severity === 'WARNING' ? '#422006' : '#1e293b',
                              color: ev.severity === 'CRITICAL' ? '#fca5a5' : ev.severity === 'WARNING' ? '#fde047' : '#94a3b8'
                            }}>
                              {ev.severity || 'INFO'}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px', fontFamily: 'monospace', color: '#38bdf8' }}>{ev.source_identity}</td>
                          <td style={{ padding: '12px 16px', fontFamily: 'monospace', color: '#f8fafc' }}>{ev.destination_identity}</td>
                          <td style={{ padding: '12px 16px', color: '#cbd5e1' }}>{ev.method} {ev.path}</td>
                        </tr>
                      ))}
                    {securityEvents.length === 0 && (
                      <tr>
                        <td colSpan={6} style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
                          No security events recorded in the current timeframe.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 6: AUDIT */}
          {activeTab === 'audit' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
                <div>
                  <h1 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '4px' }}>Tamper-Resistant Audit Log</h1>
                  <p style={{ fontSize: '13px', color: '#94a3b8' }}>Append-only compliance audit trail with cryptographic SHA-256 payload integrity verification</p>
                </div>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    onClick={handleVerifyAuditIntegrity}
                    disabled={isVerifyingAudit}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '8px 14px',
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      color: '#34d399',
                      fontSize: '13px',
                      fontWeight: 600,
                      cursor: isVerifyingAudit ? 'wait' : 'pointer'
                    }}
                  >
                    <CheckCircle2 style={{ width: '15px', height: '15px' }} />
                    {isVerifyingAudit ? 'Verifying Hashes...' : 'Verify Cryptographic Integrity'}
                  </button>
                  <button
                    onClick={handleExportAuditJSON}
                    disabled={isExportingAudit}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '8px 14px',
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      color: '#38bdf8',
                      fontSize: '13px',
                      fontWeight: 600,
                      cursor: isExportingAudit ? 'wait' : 'pointer'
                    }}
                  >
                    <Download style={{ width: '15px', height: '15px' }} />
                    Export JSON
                  </button>
                  <button
                    onClick={handleExportAuditCSV}
                    disabled={isExportingAudit}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '8px 14px',
                      backgroundColor: '#0284c7',
                      border: 'none',
                      borderRadius: '6px',
                      color: '#ffffff',
                      fontSize: '13px',
                      fontWeight: 600,
                      cursor: isExportingAudit ? 'wait' : 'pointer'
                    }}
                  >
                    <Download style={{ width: '15px', height: '15px' }} />
                    Export CSV
                  </button>
                </div>
              </div>

              {/* Verification Status Banner */}
              {auditVerifyResult && (
                <div style={{
                  padding: '12px 16px',
                  borderRadius: '8px',
                  marginBottom: '16px',
                  backgroundColor: auditVerifyResult.integrity_status === 'VERIFIED_UNMODIFIED' ? 'rgba(5, 150, 105, 0.15)' : 'rgba(220, 38, 38, 0.15)',
                  border: `1px solid ${auditVerifyResult.integrity_status === 'VERIFIED_UNMODIFIED' ? '#059669' : '#dc2626'}`,
                  display: 'flex',
                  alignItems: 'center',
                  gap: '12px'
                }}>
                  <CheckCircle2 style={{ width: '20px', height: '20px', color: auditVerifyResult.integrity_status === 'VERIFIED_UNMODIFIED' ? '#34d399' : '#f87171' }} />
                  <div>
                    <span style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                      Cryptographic Audit Status: {auditVerifyResult.integrity_status}
                    </span>
                    <p style={{ fontSize: '12px', color: '#cbd5e1', margin: 0 }}>
                      Validated {auditVerifyResult.verified_events} of {auditVerifyResult.total_events} payload SHA-256 hashes against immutable records.
                    </p>
                  </div>
                </div>
              )}

              {/* Audit Table */}
              <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', overflow: 'hidden' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8' }}>
                      <th style={{ padding: '12px 16px' }}>Timestamp</th>
                      <th style={{ padding: '12px 16px' }}>Actor</th>
                      <th style={{ padding: '12px 16px' }}>Action</th>
                      <th style={{ padding: '12px 16px' }}>Resource</th>
                      <th style={{ padding: '12px 16px' }}>Payload Integrity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditEvents.map((a) => (
                      <tr key={a.id} style={{ borderBottom: '1px solid #1e293b' }}>
                        <td style={{ padding: '12px 16px', color: '#94a3b8' }}>{new Date(a.timestamp).toLocaleString()}</td>
                        <td style={{ padding: '12px 16px', color: '#f8fafc' }}>{a.actor_id} ({a.actor_role})</td>
                        <td style={{ padding: '12px 16px', fontWeight: 600, color: '#38bdf8' }}>{a.action}</td>
                        <td style={{ padding: '12px 16px', color: '#cbd5e1' }}>{a.resource_type}:{a.resource_id.substring(0, 8)}...</td>
                        <td style={{ padding: '12px 16px' }}>
                          <span style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            fontFamily: 'monospace',
                            fontSize: '11px',
                            padding: '2px 8px',
                            borderRadius: '4px',
                            backgroundColor: '#090d16',
                            border: '1px solid #1e293b',
                            color: a.hash_verified !== false ? '#34d399' : '#f87171'
                          }}>
                            {a.hash_verified !== false ? <Check style={{ width: '11px', height: '11px' }} /> : <AlertTriangle style={{ width: '11px', height: '11px' }} />}
                            SHA256: {a.payload_hash.substring(0, 12)}...
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 7: LICENSING */}
          {activeTab === 'licensing' && (
            <div>
              <h1 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '8px' }}>Plans & Quotas Management</h1>
              <p style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '20px' }}>Commercial SaaS subscription entitlements and self-hosted Ed25519 offline license validation</p>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px', marginBottom: '24px' }}>
                {[
                  { name: 'Starter', price: '$499 / mo', workloads: '20 Workloads', envs: '2 Environments', active: currentOrg?.plan === 'starter' },
                  { name: 'Business', price: '$1,999 / mo', workloads: '100 Workloads', envs: '10 Environments', active: currentOrg?.plan === 'business' },
                  { name: 'Enterprise', price: 'Custom', workloads: 'Unlimited Workloads', envs: 'Unlimited Environments', active: currentOrg?.plan === 'enterprise' },
                ].map((tier, idx) => (
                  <div key={idx} style={{ 
                    backgroundColor: '#0f172a', 
                    border: `2px solid ${tier.active ? '#0284c7' : '#1e293b'}`, 
                    borderRadius: '8px', 
                    padding: '20px' 
                  }}>
                    <div style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>{tier.name}</div>
                    <div style={{ fontSize: '24px', fontWeight: 800, color: '#38bdf8', margin: '8px 0' }}>{tier.price}</div>
                    <ul style={{ fontSize: '13px', color: '#94a3b8', lineHeight: 1.8, paddingLeft: '18px', margin: '16px 0' }}>
                      <li>{tier.workloads}</li>
                      <li>{tier.envs}</li>
                      <li>Full SPIFFE/SPIRE Attestation</li>
                      <li>Envoy Dynamic xDS Generation</li>
                    </ul>
                    {tier.active ? (
                      <div style={{ textAlign: 'center', padding: '6px', backgroundColor: '#0369a1', color: '#fff', borderRadius: '4px', fontWeight: 600, fontSize: '12px' }}>
                        Current Active Plan
                      </div>
                    ) : (
                      <button style={{ width: '100%', padding: '6px', backgroundColor: '#1e293b', border: '1px solid #334155', color: '#cbd5e1', borderRadius: '4px', cursor: 'pointer', fontSize: '12px' }}>
                        Upgrade Plan
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </main>

      {/* MODAL 1: REGISTER WORKLOAD */}
      {isWorkloadModalOpen && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0, 0, 0, 0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '8px', width: '100%', maxWidth: '520px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>Register New Workload</h2>
              <button onClick={() => setIsWorkloadModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '20px', height: '20px' }} />
              </button>
            </div>

            {workloadError && (
              <div style={{ padding: '8px 12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '4px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
                {workloadError}
              </div>
            )}

            <form onSubmit={handleRegisterWorkloadSubmit}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Service Name</label>
                <input
                  type="text"
                  required
                  value={workloadName}
                  onChange={(e) => setWorkloadName(e.target.value)}
                  placeholder="e.g. inventory-service"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Namespace</label>
                  <input
                    type="text"
                    required
                    value={workloadNamespace}
                    onChange={(e) => setWorkloadNamespace(e.target.value)}
                    placeholder="e.g. prod"
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Subpath / Binary (Optional)</label>
                  <input
                    type="text"
                    value={workloadSubpath}
                    onChange={(e) => setWorkloadSubpath(e.target.value)}
                    placeholder="e.g. app.exe (optional)"
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                  />
                </div>
              </div>

              {/* Live Preview */}
              <div style={{ backgroundColor: '#090d16', borderRadius: '4px', padding: '10px', marginBottom: '20px', border: '1px solid #1e293b' }}>
                <div style={{ fontSize: '11px', color: '#64748b', marginBottom: '4px' }}>Verified SPIFFE ID Generated:</div>
                <div style={{ fontSize: '12px', fontFamily: 'monospace', color: '#38bdf8', wordBreak: 'break-all' }}>
                  spiffe://{currentEnv?.trust_domain || 'prod.acme.securemesh'}/ns/{workloadNamespace.trim().replace(/\s+/g, '-') || 'prod'}/sa/{workloadName.trim().replace(/\s+/g, '-') || 'service'}
                  {workloadSubpath.trim() ? `/${workloadSubpath.trim().replace(/^\/+/, '').replace(/\s+/g, '-')}` : ''}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setIsWorkloadModalOpen(false)}
                  style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: 'pointer' }}
                >
                  Register Workload
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: CREATE POLICY DRAFT */}
      {isPolicyModalOpen && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0, 0, 0, 0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '8px', width: '100%', maxWidth: '580px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>Create Zero-Trust Policy Draft</h2>
              <button onClick={() => setIsPolicyModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '20px', height: '20px' }} />
              </button>
            </div>

            {policyError && (
              <div style={{ padding: '8px 12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '4px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
                {policyError}
              </div>
            )}

            <form onSubmit={handleCreatePolicySubmit}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Policy Name</label>
                <input
                  type="text"
                  required
                  value={policyName}
                  onChange={(e) => setPolicyName(e.target.value)}
                  placeholder="e.g. orders-to-payments"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Description</label>
                <input
                  type="text"
                  value={policyDesc}
                  onChange={(e) => setPolicyDesc(e.target.value)}
                  placeholder="e.g. Authorizes order-service to invoke payment endpoints"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Source SPIFFE ID (Caller)</label>
                  <input
                    type="text"
                    required
                    value={ruleSource}
                    onChange={(e) => setRuleSource(e.target.value)}
                    placeholder={`spiffe://${currentEnv?.trust_domain || 'domain'}/ns/prod/sa/order-service`}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '12px', fontFamily: 'monospace' }}
                  />
                  {workloads.length > 0 && (
                    <div style={{ marginTop: '4px', fontSize: '11px', color: '#64748b' }}>
                      Pick from inventory:{' '}
                      {workloads.slice(0, 2).map((w) => (
                        <span
                          key={w.id}
                          onClick={() => setRuleSource(w.spiffe_id)}
                          style={{ color: '#38bdf8', cursor: 'pointer', marginRight: '6px', textDecoration: 'underline' }}
                        >
                          {w.name}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Destination SPIFFE ID</label>
                  <input
                    type="text"
                    required
                    value={ruleDest}
                    onChange={(e) => setRuleDest(e.target.value)}
                    placeholder={`spiffe://${currentEnv?.trust_domain || 'domain'}/ns/prod/sa/payment-service`}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '12px', fontFamily: 'monospace' }}
                  />
                  {workloads.length > 0 && (
                    <div style={{ marginTop: '4px', fontSize: '11px', color: '#64748b' }}>
                      Pick from inventory:{' '}
                      {workloads.slice(0, 2).map((w) => (
                        <span
                          key={w.id}
                          onClick={() => setRuleDest(w.spiffe_id)}
                          style={{ color: '#38bdf8', cursor: 'pointer', marginRight: '6px', textDecoration: 'underline' }}
                        >
                          {w.name}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '110px 110px 1fr', gap: '12px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Protocol</label>
                  <select
                    value={ruleProtocol}
                    onChange={(e) => setRuleProtocol(e.target.value as any)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#38bdf8', fontWeight: 600, fontSize: '13px' }}
                  >
                    <option value="http">HTTP</option>
                    <option value="grpc">gRPC</option>
                    <option value="tcp">TCP</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Action</label>
                  <select
                    value={ruleAction}
                    onChange={(e) => setRuleAction(e.target.value as any)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: ruleAction === 'ALLOW' ? '#34d399' : '#f87171', fontWeight: 600, fontSize: '13px' }}
                  >
                    <option value="ALLOW">ALLOW</option>
                    <option value="DENY">DENY</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Allowed Paths (comma-separated)</label>
                  <input
                    type="text"
                    value={rulePaths}
                    onChange={(e) => setRulePaths(e.target.value)}
                    placeholder="/v1/charges, /v1/refunds, *"
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                  />
                </div>
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Allowed HTTP Methods</label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', '*'].map((m) => {
                    const isSelected = ruleMethods.includes(m);
                    return (
                      <button
                        type="button"
                        key={m}
                        onClick={() => {
                          if (isSelected) {
                            setRuleMethods(ruleMethods.filter((x) => x !== m));
                          } else {
                            setRuleMethods([...ruleMethods, m]);
                          }
                        }}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '4px',
                          border: `1px solid ${isSelected ? '#0284c7' : '#334155'}`,
                          backgroundColor: isSelected ? '#0369a1' : '#090d16',
                          color: isSelected ? '#fff' : '#cbd5e1',
                          fontSize: '12px',
                          cursor: 'pointer',
                        }}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setIsPolicyModalOpen(false)}
                  style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: 'pointer' }}
                >
                  Create Policy Draft
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Sprint 3: Invite Teammate Modal */}
      {isInviteModalOpen && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0,0,0,0.7)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', width: '500px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <UserPlus style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
                <h3 style={{ fontSize: '18px', fontWeight: 600, color: '#f8fafc', margin: 0 }}>Invite New Teammate</h3>
              </div>
              <button onClick={() => setIsInviteModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '18px', height: '18px' }} />
              </button>
            </div>

            {inviteError && (
              <div style={{ padding: '8px 12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '6px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
                {inviteError}
              </div>
            )}

            <form onSubmit={handleCreateInvite}>
              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>
                  Teammate Email Address
                </label>
                <input
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="colleague@company.com"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>
                  Designated RBAC Role (Separation of Duties)
                </label>
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value)}
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                >
                  <option value="security_admin">🛡️ Security Admin — Policy authoring & workload registration</option>
                  <option value="policy_approver">⚖️ Policy Approver — Envoy xDS compilation & deployment</option>
                  <option value="auditor">📋 Compliance Auditor — Read-only verification & audit logs</option>
                  <option value="org_admin">⚙️ Organization Admin — Full infrastructure & team controls</option>
                  <option value="support_operator">🎧 Support Operator — Read-only infrastructure diagnostics</option>
                  <option value="billing_admin">💳 Billing Admin — Subscription & quota management</option>
                </select>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  Generates an immutable 7-day cryptographic invitation token. Teammates can accept directly or complete registration.
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setIsInviteModalOpen(false)}
                  style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={inviteLoading}
                  style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: 'pointer' }}
                >
                  {inviteLoading ? 'Generating...' : 'Send Invitation Link'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Sprint 4: Create Environment Modal */}
      {isEnvModalOpen && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0,0,0,0.7)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', width: '500px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Server style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
                <h3 style={{ fontSize: '18px', fontWeight: 600, color: '#f8fafc', margin: 0 }}>Create Isolated Environment</h3>
              </div>
              <button onClick={() => setIsEnvModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '18px', height: '18px' }} />
              </button>
            </div>

            {envError && (
              <div style={{ padding: '8px 12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '6px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
                {envError}
              </div>
            )}

            <form onSubmit={handleCreateEnvironment}>
              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>
                  Environment Name
                </label>
                <input
                  type="text"
                  required
                  value={newEnvName}
                  onChange={(e) => {
                    setNewEnvName(e.target.value);
                    const slug = e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, '-');
                    if (currentOrg) {
                      setNewEnvTrustDomain(`${slug}.${currentOrg.slug || 'acme'}.securemesh`);
                    }
                  }}
                  placeholder="staging, development, edge-us-east"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>
                  Cryptographic Trust Domain (SPIFFE Authority)
                </label>
                <input
                  type="text"
                  required
                  value={newEnvTrustDomain}
                  onChange={(e) => setNewEnvTrustDomain(e.target.value)}
                  placeholder="staging.acme.securemesh"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#38bdf8', fontFamily: 'monospace', fontSize: '13px' }}
                />
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                  Must be lowercase RFC 1123 DNS name. Workloads registered in this environment are strictly bound to this trust domain.
                </div>
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>
                  Description (Optional)
                </label>
                <input
                  type="text"
                  value={newEnvDesc}
                  onChange={(e) => setNewEnvDesc(e.target.value)}
                  placeholder="Pre-production testing cluster"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setIsEnvModalOpen(false)}
                  style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={envLoading}
                  style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: 'pointer' }}
                >
                  {envLoading ? 'Creating...' : 'Create Environment'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 5: VERSION HISTORY & ENVOY xDS PREVIEW */}
      {isVersionModalOpen && selectedPolicyForVersions && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0, 0, 0, 0.8)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 60, padding: '20px' }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '10px', width: '100%', maxWidth: '820px', maxHeight: '90vh', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <div style={{ padding: '20px', borderBottom: '1px solid #1e293b', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <History style={{ color: '#38bdf8', width: '22px', height: '22px' }} />
                  <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>
                    {selectedPolicyForVersions.name}
                  </h2>
                  <span style={{ padding: '2px 8px', borderRadius: '10px', fontSize: '11px', backgroundColor: '#1e293b', color: '#38bdf8', border: '1px solid #0284c7' }}>
                    Active: v{selectedPolicyForVersions.current_version}
                  </span>
                </div>
                <p style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                  Immutable policy revisions, Envoy xDS v3 compilation hashes, and targeted rollback automation.
                </p>
              </div>
              <button
                onClick={() => setIsVersionModalOpen(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '4px' }}
              >
                <X style={{ width: '20px', height: '20px' }} />
              </button>
            </div>

            {/* Sub-tabs: History vs xDS */}
            <div style={{ display: 'flex', borderBottom: '1px solid #1e293b', backgroundColor: '#090d16' }}>
              <button
                onClick={() => setActiveVersionModalTab('history')}
                style={{
                  flex: 1,
                  padding: '12px',
                  backgroundColor: activeVersionModalTab === 'history' ? '#0f172a' : 'transparent',
                  color: activeVersionModalTab === 'history' ? '#38bdf8' : '#94a3b8',
                  border: 'none',
                  borderBottom: activeVersionModalTab === 'history' ? '2px solid #38bdf8' : 'none',
                  fontWeight: 600,
                  fontSize: '13px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '8px'
                }}
              >
                <History style={{ width: '15px', height: '15px' }} />
                Revision History ({policyVersions.length})
              </button>
              <button
                onClick={() => setActiveVersionModalTab('xds')}
                style={{
                  flex: 1,
                  padding: '12px',
                  backgroundColor: activeVersionModalTab === 'xds' ? '#0f172a' : 'transparent',
                  color: activeVersionModalTab === 'xds' ? '#38bdf8' : '#94a3b8',
                  border: 'none',
                  borderBottom: activeVersionModalTab === 'xds' ? '2px solid #38bdf8' : 'none',
                  fontWeight: 600,
                  fontSize: '13px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '8px'
                }}
              >
                <Code style={{ width: '15px', height: '15px' }} />
                Envoy xDS Dynamic Config Preview
              </button>
            </div>

            {/* Modal Body */}
            <div style={{ padding: '20px', overflowY: 'auto', flex: 1 }}>
              {isLoadingVersions ? (
                <div style={{ textAlign: 'center', padding: '40px', color: '#94a3b8' }}>
                  <RefreshCw style={{ width: '24px', height: '24px', animation: 'spin 1s linear infinite', marginBottom: '8px' }} />
                  <p>Loading version history & compiling Envoy configuration...</p>
                </div>
              ) : activeVersionModalTab === 'history' ? (
                <div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    {policyVersions.slice().reverse().map((ver) => {
                      const isActive = ver.version === selectedPolicyForVersions.current_version;
                      return (
                        <div
                          key={ver.id}
                          style={{
                            backgroundColor: isActive ? 'rgba(2, 132, 199, 0.08)' : '#090d16',
                            border: `1px solid ${isActive ? '#0284c7' : '#1e293b'}`,
                            borderRadius: '8px',
                            padding: '16px',
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center'
                          }}
                        >
                          <div style={{ flex: 1, marginRight: '16px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                              <span style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc' }}>
                                Version {ver.version}
                              </span>
                              {isActive ? (
                                <span style={{ padding: '1px 8px', borderRadius: '8px', fontSize: '10px', fontWeight: 600, backgroundColor: '#064e3b', color: '#34d399' }}>
                                  ACTIVE
                                </span>
                              ) : (
                                <span style={{ padding: '1px 8px', borderRadius: '8px', fontSize: '10px', backgroundColor: '#334155', color: '#94a3b8' }}>
                                  HISTORICAL
                                </span>
                              )}
                              <span style={{ fontSize: '11px', color: '#64748b' }}>
                                {new Date(ver.created_at).toLocaleString()}
                              </span>
                            </div>

                            <p style={{ fontSize: '12px', color: '#cbd5e1', marginBottom: '8px' }}>
                              {ver.change_summary || 'Policy revision update'}
                            </p>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
                              <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#38bdf8', backgroundColor: '#0f172a', padding: '2px 6px', borderRadius: '4px', border: '1px solid #1e293b' }}>
                                SHA256: {ver.compiled_hash ? ver.compiled_hash.substring(0, 16) + '...' : 'none'}
                              </div>
                              <span style={{ fontSize: '11px', color: '#94a3b8' }}>
                                {ver.rules.length} rule{ver.rules.length === 1 ? '' : 's'} defined
                              </span>
                            </div>
                          </div>

                          <div>
                            {isActive ? (
                              <button
                                disabled
                                style={{
                                  padding: '6px 12px',
                                  backgroundColor: '#1e293b',
                                  color: '#64748b',
                                  border: '1px solid #334155',
                                  borderRadius: '4px',
                                  fontSize: '12px',
                                  fontWeight: 600,
                                  cursor: 'default'
                                }}
                              >
                                Current Active
                              </button>
                            ) : (
                              <button
                                disabled={!canDeployPolicies}
                                onClick={() => handleRollbackPolicy(selectedPolicyForVersions.id, ver.version)}
                                title={!canDeployPolicies ? "Requires Policy Approver role (Four-Eyes Principle)" : `Rollback to Version ${ver.version}`}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: '4px',
                                  padding: '6px 12px',
                                  backgroundColor: canDeployPolicies ? '#0284c7' : '#1e293b',
                                  color: canDeployPolicies ? '#fff' : '#64748b',
                                  border: 'none',
                                  borderRadius: '4px',
                                  fontSize: '12px',
                                  fontWeight: 600,
                                  cursor: canDeployPolicies ? 'pointer' : 'not-allowed',
                                  opacity: canDeployPolicies ? 1 : 0.6
                                }}
                              >
                                <RotateCcw style={{ width: '12px', height: '12px' }} />
                                Rollback to v{ver.version}
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <div>
                      <span style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                        Envoy Dynamic RBAC Filter & TLS Context v3
                      </span>
                      {compiledXDS && (
                        <span style={{ marginLeft: '10px', fontSize: '11px', fontFamily: 'monospace', color: '#38bdf8' }}>
                          Hash: {compiledXDS.config_hash}
                        </span>
                      )}
                    </div>
                    <button
                      onClick={() => {
                        if (compiledXDS) {
                          navigator.clipboard.writeText(JSON.stringify(compiledXDS, null, 2));
                          setCopiedXDS(true);
                          setTimeout(() => setCopiedXDS(false), 2500);
                        }
                      }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '4px',
                        padding: '4px 10px',
                        backgroundColor: '#1e293b',
                        border: '1px solid #334155',
                        borderRadius: '4px',
                        color: copiedXDS ? '#34d399' : '#cbd5e1',
                        fontSize: '12px',
                        cursor: 'pointer'
                      }}
                    >
                      {copiedXDS ? <Check style={{ width: '13px', height: '13px' }} /> : <Copy style={{ width: '13px', height: '13px' }} />}
                      {copiedXDS ? 'Copied!' : 'Copy xDS JSON'}
                    </button>
                  </div>

                  <pre style={{
                    backgroundColor: '#090d16',
                    border: '1px solid #1e293b',
                    borderRadius: '6px',
                    padding: '16px',
                    fontSize: '12px',
                    fontFamily: 'monospace',
                    color: '#38bdf8',
                    overflowX: 'auto',
                    maxHeight: '450px',
                    lineHeight: '1.5'
                  }}>
                    {compiledXDS ? JSON.stringify(compiledXDS, null, 2) : 'No xDS bundle compiled.'}
                  </pre>
                </div>
              )}
            </div>

            <div style={{ padding: '16px 20px', borderTop: '1px solid #1e293b', display: 'flex', justifyContent: 'flex-end', backgroundColor: '#090d16' }}>
              <button
                onClick={() => setIsVersionModalOpen(false)}
                style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 6: EDIT POLICY RULES */}
      {isEditPolicyModalOpen && editingPolicy && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0, 0, 0, 0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 60 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '8px', width: '100%', maxWidth: '580px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div>
                <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc' }}>
                  Edit Policy: {editingPolicy.name}
                </h2>
                <span style={{ fontSize: '12px', color: '#94a3b8' }}>
                  Saving will generate Version {editingPolicy.current_version + 1} and compile new Envoy xDS bundle
                </span>
              </div>
              <button onClick={() => setIsEditPolicyModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '20px', height: '20px' }} />
              </button>
            </div>

            {editPolicyError && (
              <div style={{ padding: '8px 12px', backgroundColor: '#450a0a', border: '1px solid #dc2626', borderRadius: '4px', color: '#fca5a5', marginBottom: '16px', fontSize: '13px' }}>
                {editPolicyError}
              </div>
            )}

            <form onSubmit={handleEditPolicySubmit}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Policy Name</label>
                <input
                  type="text"
                  required
                  value={editPolicyName}
                  onChange={(e) => setEditPolicyName(e.target.value)}
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Description</label>
                <input
                  type="text"
                  value={editPolicyDesc}
                  onChange={(e) => setEditPolicyDesc(e.target.value)}
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Change Summary / Revision Note</label>
                <input
                  type="text"
                  required
                  value={editChangeSummary}
                  onChange={(e) => setEditChangeSummary(e.target.value)}
                  placeholder="e.g. Added /v1/refunds endpoint authorization"
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Source SPIFFE ID (Caller)</label>
                  <input
                    type="text"
                    required
                    value={editRuleSource}
                    onChange={(e) => setEditRuleSource(e.target.value)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '12px', fontFamily: 'monospace' }}
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Destination SPIFFE ID</label>
                  <input
                    type="text"
                    required
                    value={editRuleDest}
                    onChange={(e) => setEditRuleDest(e.target.value)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '12px', fontFamily: 'monospace' }}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '110px 110px 1fr', gap: '12px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Protocol</label>
                  <select
                    value={editRuleProtocol}
                    onChange={(e) => setEditRuleProtocol(e.target.value as any)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#38bdf8', fontWeight: 600, fontSize: '13px' }}
                  >
                    <option value="http">HTTP</option>
                    <option value="grpc">gRPC</option>
                    <option value="tcp">TCP</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Action</label>
                  <select
                    value={editRuleAction}
                    onChange={(e) => setEditRuleAction(e.target.value as any)}
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: editRuleAction === 'ALLOW' ? '#34d399' : '#f87171', fontWeight: 600, fontSize: '13px' }}
                  >
                    <option value="ALLOW">ALLOW</option>
                    <option value="DENY">DENY</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Allowed Paths (comma-separated)</label>
                  <input
                    type="text"
                    value={editRulePaths}
                    onChange={(e) => setEditRulePaths(e.target.value)}
                    placeholder="/v1/charges, /v1/refunds, *"
                    style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                  />
                </div>
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Allowed HTTP Methods</label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', '*'].map((m) => {
                    const isSelected = editRuleMethods.includes(m);
                    return (
                      <button
                        type="button"
                        key={m}
                        onClick={() => {
                          if (isSelected) {
                            setEditRuleMethods(editRuleMethods.filter((x) => x !== m));
                          } else {
                            setEditRuleMethods([...editRuleMethods, m]);
                          }
                        }}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '4px',
                          border: `1px solid ${isSelected ? '#0284c7' : '#334155'}`,
                          backgroundColor: isSelected ? '#0369a1' : '#090d16',
                          color: isSelected ? '#fff' : '#cbd5e1',
                          fontSize: '12px',
                          cursor: 'pointer',
                        }}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setIsEditPolicyModalOpen(false)}
                  style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isUpdatingPolicy}
                  style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: isUpdatingPolicy ? 'wait' : 'pointer' }}
                >
                  {isUpdatingPolicy ? 'Saving & Compiling...' : `Save Revision ${editingPolicy.current_version + 1}`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 7: SIEM ALERT WEBHOOK CONFIGURATION */}
      {isWebhookModalOpen && (
        <div style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0, 0, 0, 0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 60 }}>
          <div style={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: '8px', width: '100%', maxWidth: '540px', padding: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Bell style={{ color: '#38bdf8', width: '22px', height: '22px' }} />
                <div>
                  <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#f8fafc', margin: 0 }}>SIEM Alert Forwarding</h2>
                  <span style={{ fontSize: '12px', color: '#94a3b8' }}>Forward CRITICAL threats and unauthorized ingress to Splunk / Elastic / Datadog</span>
                </div>
              </div>
              <button onClick={() => setIsWebhookModalOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '20px', height: '20px' }} />
              </button>
            </div>

            <form onSubmit={handleSaveWebhook}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Webhook Destination URL</label>
                <input
                  type="url"
                  required
                  placeholder="https://siem-collector.acme.com/api/v1/alerts"
                  value={webhookUrlInput}
                  onChange={(e) => setWebhookUrlInput(e.target.value)}
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px', fontFamily: 'monospace' }}
                />
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '6px' }}>Authorization Secret Token (Optional)</label>
                <input
                  type="password"
                  placeholder="Bearer token or HMAC secret header"
                  value={webhookSecretInput}
                  onChange={(e) => setWebhookSecretInput(e.target.value)}
                  style={{ width: '100%', padding: '8px 12px', backgroundColor: '#090d16', border: '1px solid #334155', borderRadius: '4px', color: '#f8fafc', fontSize: '13px' }}
                />
              </div>

              <div style={{ marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <input
                  type="checkbox"
                  id="webhookEnabled"
                  checked={webhookEnabledInput}
                  onChange={(e) => setWebhookEnabledInput(e.target.checked)}
                  style={{ accentColor: '#0284c7', width: '16px', height: '16px', cursor: 'pointer' }}
                />
                <label htmlFor="webhookEnabled" style={{ fontSize: '13px', color: '#cbd5e1', cursor: 'pointer' }}>
                  Enable automatic forwarding for high-severity threat events
                </label>
              </div>

              {webhookTestResult && (
                <div style={{
                  padding: '8px 12px',
                  borderRadius: '4px',
                  marginBottom: '16px',
                  fontSize: '12px',
                  backgroundColor: webhookTestResult.includes('error') ? '#450a0a' : 'rgba(5, 150, 105, 0.2)',
                  color: webhookTestResult.includes('error') ? '#fca5a5' : '#34d399',
                  border: `1px solid ${webhookTestResult.includes('error') ? '#dc2626' : '#059669'}`
                }}>
                  {webhookTestResult}
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '20px' }}>
                <button
                  type="button"
                  onClick={handleTestWebhook}
                  disabled={isTestingWebhook || !webhookUrlInput}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '8px 14px',
                    backgroundColor: '#1e293b',
                    border: '1px solid #334155',
                    borderRadius: '4px',
                    color: '#38bdf8',
                    fontSize: '13px',
                    fontWeight: 600,
                    cursor: (!webhookUrlInput || isTestingWebhook) ? 'not-allowed' : 'pointer',
                    opacity: (!webhookUrlInput || isTestingWebhook) ? 0.6 : 1
                  }}
                >
                  <Send style={{ width: '14px', height: '14px' }} />
                  {isTestingWebhook ? 'Dispatching...' : 'Test Dispatch'}
                </button>

                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    type="button"
                    onClick={() => setIsWebhookModalOpen(false)}
                    style={{ padding: '8px 16px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '4px', color: '#cbd5e1', fontSize: '13px', cursor: 'pointer' }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    style={{ padding: '8px 16px', backgroundColor: '#0284c7', border: 'none', borderRadius: '4px', color: '#ffffff', fontWeight: 600, fontSize: '13px', cursor: 'pointer' }}
                  >
                    Save Configuration
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
