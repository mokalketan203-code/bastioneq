export interface RoleDefinition {
  id: string;
  name: string;
  description: string;
  permissions: string[];
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_platform_admin: boolean;
  status: string;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
  organization?: Organization;
  role: string;
}

export interface UserProfileResponse {
  user: User;
  organization?: Organization;
  organizations?: Organization[];
  role: string;
  is_platform_admin: boolean;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  plan: 'starter' | 'business' | 'enterprise';
  status: string;
  created_at: string;
}

export interface Environment {
  id: string;
  organization_id: string;
  name: string;
  trust_domain: string;
  description?: string;
  created_at: string;
}

export interface Workload {
  id: string;
  organization_id: string;
  environment_id: string;
  name: string;
  spiffe_id: string;
  status: 'active' | 'pending_attestation' | 'degraded' | 'offline';
  active_config_version?: string;
  last_heartbeat?: string;
}

export interface PolicyRule {
  source_spiffe_id: string;
  destination_spiffe_id: string;
  protocol: 'http' | 'grpc' | 'tcp';
  methods?: string[];
  paths?: string[];
  ports?: number[];
  action: 'ALLOW' | 'DENY';
}

export interface Policy {
  id: string;
  organization_id: string;
  environment_id: string;
  name: string;
  description?: string;
  status: 'draft' | 'validated' | 'deployed' | 'rolled_back';
  current_version: number;
  rules: PolicyRule[];
  created_at: string;
  updated_at: string;
}

export interface PolicyVersion {
  id: string;
  policy_id: string;
  version: number;
  rules: PolicyRule[];
  compiled_hash: string;
  compiled_xds?: any;
  created_by?: string;
  change_summary?: string;
  created_at: string;
}

export interface EnvoyCompilationResult {
  version: string;
  organization_id: string;
  environment_id: string;
  config_hash: string;
  envoy_rbac: Record<string, any>;
  tls_context: Record<string, any>;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  environment_id: string;
  source_identity: string;
  destination_identity: string;
  protocol: string;
  method?: string;
  path?: string;
  decision: 'PERMITTED' | 'DENIED_UNAUTHORIZED' | 'DENIED_EXPIRED_CERT' | 'RATE_LIMITED';
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  policy_id?: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actor_id: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  payload_hash: string;
  payload?: Record<string, any>;
}

export interface OrganizationMember {
  id: string;
  organization_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role_id: string;
  status: string;
  joined_at: string;
}

export interface Invitation {
  id: string;
  organization_id: string;
  email: string;
  role_id: string;
  token: string;
  invited_by?: string;
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  expires_at: string;
  created_at: string;
  updated_at: string;
}

export interface SimulationResult {
  decision: 'PERMITTED' | 'DENIED_DEFAULT' | 'DENIED_EXPLICIT';
  allowed: boolean;
  matched_rule?: number;
  explanation: string;
}
