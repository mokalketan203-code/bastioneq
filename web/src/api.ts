import { Organization, Environment, Workload, Policy, SecurityEvent, AuditEvent, SimulationResult } from './types';

// In-memory token storage (defends against XSS token harvesting from localStorage per Section 4.3)
let inMemoryToken: string | null = null;

export const setSessionToken = (token: string | null) => {
  inMemoryToken = token;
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
    throw new Error(errorBody.message || `Request failed with status ${res.status}`);
  }
  return res.json();
}

export const api = {
  // Auth helper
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
  listOrganizations: () => request<Organization[]>('/v1/organizations'),
  getOrganization: (id: string) => request<Organization>(`/v1/organizations/${id}`),

  // Environments
  createEnvironment: (data: { organization_id: string; name: string; trust_domain: string; description?: string }) =>
    request<Environment>('/v1/environments', { method: 'POST', body: JSON.stringify(data) }),
  listEnvironments: (orgId: string) => request<Environment[]>(`/v1/environments?organization_id=${orgId}`),

  // Workloads
  createWorkload: (data: { environment_id: string; name: string; spiffe_id: string }) =>
    request<Workload>('/v1/workloads', { method: 'POST', body: JSON.stringify(data) }),
  listWorkloads: (envId?: string) =>
    request<Workload[]>(envId ? `/v1/workloads?environment_id=${envId}` : '/v1/workloads'),

  // Policies
  createPolicy: (data: any) => request<Policy>('/v1/policies', { method: 'POST', body: JSON.stringify(data) }),
  listPolicies: (envId?: string) =>
    request<Policy[]>(envId ? `/v1/policies?environment_id=${envId}` : '/v1/policies'),
  validatePolicy: (policyId: string) =>
    request<{ valid: boolean; conflicts?: string[]; errors?: string[] }>(`/v1/policies/${policyId}/validate`, { method: 'POST' }),
  simulatePolicy: (policyId: string, req: any) =>
    request<SimulationResult>(`/v1/policies/${policyId}/simulate`, { method: 'POST', body: JSON.stringify(req) }),
  deployPolicy: (policyId: string) =>
    request<{ status: string; config_hash: string }>(`/v1/policies/${policyId}/deployments`, { method: 'POST' }),
  rollbackPolicy: (policyId: string) =>
    request<{ status: string; rolled_back_to_version: number }>(`/v1/policies/${policyId}/rollback`, { method: 'POST' }),

  // Telemetry & Auditing
  listSecurityEvents: (envId?: string) =>
    request<SecurityEvent[]>(envId ? `/v1/security/events?environment_id=${envId}` : '/v1/security/events'),
  listAuditEvents: () => request<AuditEvent[]>('/v1/audit-events'),
};
