import { 
  Organization, Environment, Workload, Policy, PolicyVersion, EnvoyCompilationResult, SecurityEvent, SecurityStats, AuditEvent, AuditVerificationReport, AlertWebhookConfig, SimulationResult,
  AuthResponse, UserProfileResponse, RoleDefinition, OrganizationMember, Invitation 
} from './types';

// In-memory token storage with safe sessionStorage fallback for session persistence
let inMemoryToken: string | null = (typeof window !== 'undefined' && window.sessionStorage) 
  ? window.sessionStorage.getItem('securemesh_token') 
  : null;

export const setSessionToken = (token: string | null) => {
  inMemoryToken = token;
  if (typeof window !== 'undefined' && window.sessionStorage) {
    if (token) {
      window.sessionStorage.setItem('securemesh_token', token);
    } else {
      window.sessionStorage.removeItem('securemesh_token');
    }
  }
};

export const getSessionToken = () => inMemoryToken;

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  headers.set('Content-Type', 'application/json');

  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    const errorBody = await res.json().catch(() => ({ message: res.statusText }));
    let msg = errorBody.message || `Request failed with status ${res.status}`;
    if (Array.isArray(errorBody.details) && errorBody.details.length > 0) {
      msg = `${msg}: ${errorBody.details.join('; ')}`;
    } else if (Array.isArray(errorBody.conflicts) && errorBody.conflicts.length > 0) {
      msg = `${msg}: ${errorBody.conflicts.join('; ')}`;
    }
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  // Sprint 1 Public Auth & Session Endpoints
  async register(data: { 
    email: string; 
    password: string; 
    full_name: string; 
    organization_name?: string; 
    plan?: string 
  }): Promise<AuthResponse> {
    const res = await request<AuthResponse>('/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(data),
    });
    setSessionToken(res.access_token);
    return res;
  },

  async login(data: { email: string; password: string }): Promise<AuthResponse> {
    const res = await request<AuthResponse>('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(data),
    });
    setSessionToken(res.access_token);
    return res;
  },

  async getMe(): Promise<UserProfileResponse> {
    return request<UserProfileResponse>('/v1/auth/me');
  },

  listRoles(): Promise<RoleDefinition[]> {
    return request<RoleDefinition[]>('/v1/auth/roles');
  },

  async switchRole(role: string): Promise<AuthResponse> {
    const res = await request<AuthResponse>('/v1/auth/switch-role', {
      method: 'POST',
      body: JSON.stringify({ role }),
    });
    setSessionToken(res.access_token);
    return res;
  },

  logout(): void {
    setSessionToken(null);
  },

  // Backward compatibility auth helper
  async authenticate(userId: string, orgId: string, role: string, isPlatformAdmin = false): Promise<string> {
    const res = await request<{ access_token: string }>('/v1/auth/token', {
      method: 'POST',
      body: JSON.stringify({ user_id: userId, organization_id: orgId, role, is_platform_admin: isPlatformAdmin }),
    });
    setSessionToken(res.access_token);
    return res.access_token;
  },

  // Health
  checkHealth: () => request<{ status: string }>('/healthz'),
  checkReady: () => request<{ status: string; database: string }>('/readyz'),

  // Organizations
  createOrganization: (data: { name: string; slug: string; plan?: string }) =>
    request<Organization>('/v1/organizations', { method: 'POST', body: JSON.stringify(data) }),
  listOrganizations: async () => {
    const res = await request<Organization[]>('/v1/organizations');
    return Array.isArray(res) ? res : [];
  },
  getOrganization: (id: string) => request<Organization>(`/v1/organizations/${id}`),

  // Environments
  createEnvironment: (data: { organization_id: string; name: string; trust_domain: string; description?: string }) =>
    request<Environment>('/v1/environments', { method: 'POST', body: JSON.stringify(data) }),
  listEnvironments: async (orgId: string) => {
    const res = await request<Environment[]>(`/v1/environments?organization_id=${orgId}`);
    return Array.isArray(res) ? res : [];
  },
  updateEnvironment: (envId: string, data: { name: string; description?: string }) =>
    request<Environment>(`/v1/environments/${envId}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteEnvironment: (envId: string, force = false) =>
    request<void>(`/v1/environments/${envId}${force ? '?force=true' : ''}`, { method: 'DELETE' }),

  // Workloads
  createWorkload: (data: { environment_id: string; name: string; spiffe_id: string }) =>
    request<Workload>('/v1/workloads', { method: 'POST', body: JSON.stringify(data) }),
  listWorkloads: async (envId?: string) => {
    const res = await request<Workload[]>(envId ? `/v1/workloads?environment_id=${envId}` : '/v1/workloads');
    return Array.isArray(res) ? res : [];
  },

  // Policies
  createPolicy: (data: any) => request<Policy>('/v1/policies', { method: 'POST', body: JSON.stringify(data) }),
  getPolicy: (policyId: string) => request<Policy>(`/v1/policies/${policyId}`),
  updatePolicy: (policyId: string, data: { name?: string; description?: string; rules: any[]; change_summary?: string }) =>
    request<Policy>(`/v1/policies/${policyId}`, { method: 'PUT', body: JSON.stringify(data) }),
  listPolicies: async (envId?: string) => {
    const res = await request<Policy[]>(envId ? `/v1/policies?environment_id=${envId}` : '/v1/policies');
    return Array.isArray(res) ? res : [];
  },
  listPolicyVersions: async (policyId: string) => {
    const res = await request<PolicyVersion[]>(`/v1/policies/${policyId}/versions`);
    return Array.isArray(res) ? res : [];
  },
  getPolicyVersion: (policyId: string, versionNumber: number) =>
    request<PolicyVersion>(`/v1/policies/${policyId}/versions/${versionNumber}`),
  compilePolicy: (policyId: string) =>
    request<EnvoyCompilationResult>(`/v1/policies/${policyId}/compile`, { method: 'POST' }),
  validatePolicy: (policyId: string) =>
    request<{ valid: boolean; conflicts?: string[]; errors?: string[] }>(`/v1/policies/${policyId}/validate`, { method: 'POST' }),
  simulatePolicy: (policyId: string, req: any) =>
    request<SimulationResult>(`/v1/policies/${policyId}/simulate`, { method: 'POST', body: JSON.stringify(req) }),
  deployPolicy: (policyId: string) =>
    request<{ status: string; config_hash: string; envoy_bundle?: any }>(`/v1/policies/${policyId}/deployments`, { method: 'POST' }),
  rollbackPolicy: (policyId: string, targetVersion?: number) =>
    request<{ status: string; rolled_back_to_version: number; deployment_id?: string; config_hash?: string; envoy_bundle?: any }>(
      `/v1/policies/${policyId}/rollback`,
      {
        method: 'POST',
        body: targetVersion ? JSON.stringify({ target_version: targetVersion }) : undefined,
      }
    ),

  // Telemetry & Auditing (Sprint 6)
  listSecurityEvents: async (params?: { environment_id?: string; decision?: string; severity?: string; source_identity?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.environment_id) q.set('environment_id', params.environment_id);
    if (params?.decision) q.set('decision', params.decision);
    if (params?.severity) q.set('severity', params.severity);
    if (params?.source_identity) q.set('source_identity', params.source_identity);
    if (params?.limit) q.set('limit', String(params.limit));
    const qs = q.toString();
    const res = await request<SecurityEvent[]>(qs ? `/v1/security/events?${qs}` : '/v1/security/events');
    return Array.isArray(res) ? res : [];
  },
  getSecurityStats: (envId?: string) =>
    request<SecurityStats>(envId ? `/v1/security/stats?environment_id=${envId}` : '/v1/security/stats'),
  listAuditEvents: async (params?: { action?: string; resource_type?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.action) q.set('action', params.action);
    if (params?.resource_type) q.set('resource_type', params.resource_type);
    if (params?.limit) q.set('limit', String(params.limit));
    const qs = q.toString();
    const res = await request<AuditEvent[]>(qs ? `/v1/audit-events?${qs}` : '/v1/audit-events');
    return Array.isArray(res) ? res : [];
  },
  exportAuditEventsJSON: (limit = 1000) =>
    request<AuditVerificationReport>(`/v1/audit-events/export?format=json&limit=${limit}`),
  exportAuditEventsCSV: async (limit = 1000): Promise<string> => {
    const token = getSessionToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`/v1/audit-events/export?format=csv&limit=${limit}`, { headers });
    if (!res.ok) {
      throw new Error(`Export failed: ${res.status} ${res.statusText}`);
    }
    return res.text();
  },
  getAuditExportCSVUrl: (limit = 1000) => `/v1/audit-events/export?format=csv&limit=${limit}`,
  verifyAuditIntegrity: () =>
    request<{ organization_id: string; total_events: number; verified_events: number; tampered_events: number; all_hashes_valid: boolean; integrity_status: string; verified_at: string }>(
      '/v1/audit-events/verify'
    ),
  getAlertWebhook: () => request<AlertWebhookConfig>('/v1/security/alerts/webhook'),
  saveAlertWebhook: (data: { webhook_url: string; secret_token?: string; enabled: boolean; events_filter?: string[] }) =>
    request<AlertWebhookConfig>('/v1/security/alerts/webhook', { method: 'POST', body: JSON.stringify(data) }),
  testAlertWebhook: () =>
    request<{ status: string; webhook_url: string; delivered: boolean; delivery_error?: string; payload: any }>(
      '/v1/security/alerts/test',
      { method: 'POST' }
    ),

  // Team & Organization Management (Sprint 3)
  listMembers: async (orgId: string) => {
    const res = await request<OrganizationMember[]>(`/v1/organizations/${orgId}/members`);
    return Array.isArray(res) ? res : [];
  },
  updateMemberRole: (orgId: string, userId: string, role: string) =>
    request<{ status: string; user_id: string; role: string }>(`/v1/organizations/${orgId}/members/${userId}/role`, {
      method: 'PUT',
      body: JSON.stringify({ role }),
    }),
  removeMember: (orgId: string, userId: string) =>
    request<void>(`/v1/organizations/${orgId}/members/${userId}`, { method: 'DELETE' }),

  listInvitations: async (orgId: string) => {
    const res = await request<Invitation[]>(`/v1/organizations/${orgId}/invitations`);
    return Array.isArray(res) ? res : [];
  },
  createInvitation: (orgId: string, data: { email: string; role_id: string }) =>
    request<Invitation>(`/v1/organizations/${orgId}/invitations`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  revokeInvitation: (orgId: string, invId: string) =>
    request<{ status: string }>(`/v1/organizations/${orgId}/invitations/${invId}`, { method: 'DELETE' }),

  getInvitationByToken: (token: string) => request<any>(`/v1/invitations/${token}`),
  acceptInvitation: (token: string, data?: { full_name?: string; password?: string }) =>
    request<any>(`/v1/invitations/${token}/accept`, {
      method: 'POST',
      body: JSON.stringify(data || {}),
    }),
};
