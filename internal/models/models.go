package models

import (
	"encoding/json"
	"time"
)

// Role identifiers as defined in RBAC specifications.
const (
	RolePlatformAdmin    = "platform_admin"
	RoleSupportOperator  = "support_operator"
	RoleOrgOwner         = "org_owner"
	RoleOrgAdmin         = "org_admin"
	RoleSecurityAdmin    = "security_admin"
	RolePolicyApprover   = "policy_approver"
	RoleAuditor          = "auditor"
	RoleBillingAdmin     = "billing_admin"
	RoleAutomationClient = "automation_client"
)

// Organization represents a customer organization (tenant).
type Organization struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Plan      string    `json:"plan"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// User represents an administrative or operational human user.
type User struct {
	ID              string    `json:"id"`
	Email           string    `json:"email"`
	PasswordHash    string    `json:"-"`
	FullName        string    `json:"full_name"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// OrganizationMembership maps a user to an organization with a specific RBAC role.
type OrganizationMembership struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	UserID         string    `json:"user_id"`
	RoleID         string    `json:"role_id"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// OrganizationMemberDetails represents an organization member joined with user profile data.
type OrganizationMemberDetails struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	UserID         string    `json:"user_id"`
	Email          string    `json:"email"`
	FullName       string    `json:"full_name"`
	RoleID         string    `json:"role_id"`
	Status         string    `json:"status"`
	JoinedAt       time.Time `json:"joined_at"`
}

// Invitation represents a pending or historical invitation for a user to join an organization.
type Invitation struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Email          string    `json:"email"`
	RoleID         string    `json:"role_id"`
	Token          string    `json:"token"`
	InvitedBy      string    `json:"invited_by,omitempty"`
	Status         string    `json:"status"` // pending, accepted, revoked, expired
	ExpiresAt      time.Time `json:"expires_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Environment represents an infrastructure isolation boundary (e.g. staging, prod-aws).
type Environment struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Name           string    `json:"name"`
	TrustDomain    string    `json:"trust_domain"`
	Description    string    `json:"description,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Workload represents an individual microservice registered within an environment.
type Workload struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organization_id"`
	EnvironmentID       string     `json:"environment_id"`
	Name                string     `json:"name"`
	SPIFFEID            string     `json:"spiffe_id"`
	Status              string     `json:"status"` // active, pending_attestation, degraded, offline
	ActiveConfigVersion string     `json:"active_config_version,omitempty"`
	LastHeartbeat       *time.Time `json:"last_heartbeat,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// PolicyRule defines an explicit zero-trust authorization rule between workloads.
type PolicyRule struct {
	SourceSPIFFEID      string   `json:"source_spiffe_id"`
	DestinationSPIFFEID string   `json:"destination_spiffe_id"`
	Protocol            string   `json:"protocol"` // http, grpc, tcp
	Methods             []string `json:"methods,omitempty"`
	Paths               []string `json:"paths,omitempty"`
	Ports               []int    `json:"ports,omitempty"`
	Action              string   `json:"action"` // ALLOW or DENY
}

// Policy represents a declarative communication policy document.
type Policy struct {
	ID             string       `json:"id"`
	OrganizationID string       `json:"organization_id"`
	EnvironmentID  string       `json:"environment_id"`
	Name           string       `json:"name"`
	Description    string       `json:"description,omitempty"`
	Status         string       `json:"status"` // draft, validated, deployed, rolled_back
	CurrentVersion int          `json:"current_version"`
	Rules          []PolicyRule `json:"rules"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
}

// PolicyVersion tracks immutable historical versions of a policy.
type PolicyVersion struct {
	ID            string          `json:"id"`
	PolicyID      string          `json:"policy_id"`
	Version       int             `json:"version"`
	Rules         []PolicyRule    `json:"rules"`
	CompiledHash  string          `json:"compiled_hash"`
	CompiledXDS   json.RawMessage `json:"compiled_xds,omitempty"`
	CreatedBy     string          `json:"created_by,omitempty"`
	ChangeSummary string          `json:"change_summary,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// PolicyDeployment tracks the rollout status of a policy version.
type PolicyDeployment struct {
	ID              string     `json:"id"`
	OrganizationID  string     `json:"organization_id"`
	PolicyID        string     `json:"policy_id"`
	PolicyVersion   int        `json:"policy_version"`
	Status          string     `json:"status"` // in_progress, successful, failed, rolled_back
	DeployedBy      string     `json:"deployed_by,omitempty"`
	RollbackVersion *int       `json:"rollback_version,omitempty"`
	DeployedAt      time.Time  `json:"deployed_at"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
}

// SecurityEvent records data-plane authorization decisions.
type SecurityEvent struct {
	ID                  string    `json:"id"`
	Timestamp           time.Time `json:"timestamp"`
	OrganizationID      string    `json:"organization_id"`
	EnvironmentID       string    `json:"environment_id"`
	SourceIdentity      string    `json:"source_identity"`
	DestinationIdentity string    `json:"destination_identity"`
	Protocol            string    `json:"protocol"`
	Method              string    `json:"method,omitempty"`
	Path                string    `json:"path,omitempty"`
	Decision            string    `json:"decision"` // PERMITTED, DENIED_UNAUTHORIZED, DENIED_EXPIRED_CERT
	Severity            string    `json:"severity"` // INFO, WARNING, CRITICAL
	PolicyID            string    `json:"policy_id,omitempty"`
	PolicyVersion       int       `json:"policy_version,omitempty"`
}

// AuditEvent records an administrative mutation for compliance and non-repudiation.
type AuditEvent struct {
	ID             string                 `json:"id"`
	OrganizationID string                 `json:"organization_id,omitempty"`
	Timestamp      time.Time              `json:"timestamp"`
	ActorID        string                 `json:"actor_id"`
	ActorRole      string                 `json:"actor_role"`
	Action         string                 `json:"action"`
	ResourceType   string                 `json:"resource_type"`
	ResourceID     string                 `json:"resource_id"`
	IPAddress      string                 `json:"ip_address,omitempty"`
	Payload        map[string]interface{} `json:"payload,omitempty"`
	PayloadHash    string                 `json:"payload_hash"`
}

// SecurityStats represents telemetry aggregate metrics.
type SecurityStats struct {
	TotalEvents        int            `json:"total_events"`
	PermittedCount     int            `json:"permitted_count"`
	DeniedCount        int            `json:"denied_count"`
	DeniedUnauthorized int            `json:"denied_unauthorized"`
	DeniedExpiredCert  int            `json:"denied_expired_cert"`
	RateLimited        int            `json:"rate_limited"`
	CriticalAlerts     int            `json:"critical_alerts"`
	WarningAlerts      int            `json:"warning_alerts"`
	AllowedPercentage  float64        `json:"allowed_percentage"`
	DecisionsBreakdown map[string]int `json:"decisions_breakdown"`
	SeverityBreakdown  map[string]int `json:"severity_breakdown"`
}

// AuditVerificationReport represents the cryptographic audit trail integrity report.
type AuditVerificationReport struct {
	OrganizationID  string            `json:"organization_id"`
	ExportedAt      time.Time         `json:"exported_at"`
	TotalRecords    int               `json:"total_records"`
	IntegrityStatus string            `json:"integrity_status"` // VERIFIED_UNMODIFIED, TAMPER_DETECTED
	AllHashesValid  bool              `json:"all_hashes_valid"`
	Events          []AuditExportItem `json:"events"`
}

// AuditExportItem represents an audit event enriched with cryptographic hash validation status.
type AuditExportItem struct {
	ID           string                 `json:"id"`
	Timestamp    time.Time              `json:"timestamp"`
	ActorID      string                 `json:"actor_id"`
	ActorRole    string                 `json:"actor_role"`
	Action       string                 `json:"action"`
	ResourceType string                 `json:"resource_type"`
	ResourceID   string                 `json:"resource_id"`
	IPAddress    string                 `json:"ip_address,omitempty"`
	Payload      map[string]interface{} `json:"payload,omitempty"`
	PayloadHash  string                 `json:"payload_hash"`
	HashVerified bool                   `json:"hash_verified"`
}

// AlertWebhookConfig represents a SIEM or webhook endpoint for forwarding critical events.
type AlertWebhookConfig struct {
	ID               string    `json:"id"`
	OrganizationID   string    `json:"organization_id"`
	WebhookURL       string    `json:"webhook_url"`
	SecretToken      string    `json:"secret_token,omitempty"`
	SecretConfigured bool      `json:"secret_configured"`
	Enabled          bool      `json:"enabled"`
	EventsFilter     []string  `json:"events_filter"` // e.g. ["CRITICAL", "DENIED_UNAUTHORIZED"]
	UpdatedAt        time.Time `json:"updated_at"`
}
