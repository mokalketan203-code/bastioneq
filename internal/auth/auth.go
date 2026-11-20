package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/securemesh/securemesh/internal/models"
)

var (
	ErrInvalidToken   = errors.New("invalid or malformed token")
	ErrTokenExpired   = errors.New("token has expired")
	ErrUnauthorized   = errors.New("unauthorized")
	ErrForbidden      = errors.New("permission denied for current role")
)

// Claims represents authenticated caller claims in SecureMesh.
type Claims struct {
	UserID         string    `json:"sub"`
	OrganizationID string    `json:"org_id,omitempty"`
	Role           string    `json:"role"`
	IsPlatformAdmin bool     `json:"is_platform_admin"`
	IssuedAt       int64     `json:"iat"`
	ExpiresAt      int64     `json:"exp"`
	Issuer         string    `json:"iss"`
}

// TokenManager handles generation and cryptographic verification of JWT tokens.
type TokenManager struct {
	secret []byte
	issuer string
}

// NewTokenManager initializes a JWT manager with a verified secret.
func NewTokenManager(secret string, issuer string) (*TokenManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("JWT secret must be at least 32 characters")
	}
	if issuer == "" {
		issuer = "securemesh-auth"
	}
	return &TokenManager{
		secret: []byte(secret),
		issuer: issuer,
	}, nil
}

// GenerateToken creates an HMAC-SHA256 signed JWT.
func (tm *TokenManager) GenerateToken(userID string, orgID string, role string, isPlatformAdmin bool, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		UserID:          userID,
		OrganizationID:  orgID,
		Role:            role,
		IsPlatformAdmin: isPlatformAdmin,
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(ttl).Unix(),
		Issuer:          tm.issuer,
	}

	headerJSON := `{"alg":"HS256","typ":"JWT"}`
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	payload := encodedHeader + "." + encodedClaims

	mac := hmac.New(sha256.New, tm.secret)
	mac.Write([]byte(payload))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return payload + "." + signature, nil
}

// VerifyToken validates the cryptographic signature and expiration of a JWT.
func (tm *TokenManager) VerifyToken(tokenString string) (*Claims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}

	payload := parts[0] + "." + parts[1]
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidToken
	}

	mac := hmac.New(sha256.New, tm.secret)
	mac.Write([]byte(payload))
	expectedSig := mac.Sum(nil)

	if subtle.ConstantTimeCompare(signature, expectedSig) != 1 {
		return nil, ErrInvalidToken
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}

	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, ErrInvalidToken
	}

	if time.Now().UTC().Unix() > claims.ExpiresAt {
		return nil, ErrTokenExpired
	}

	return &claims, nil
}

// HashPassword hashes a user password with a cryptographically secure random salt using SHA-256 rounds.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	hash := h.Sum(nil)

	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(hash), nil
}

// VerifyPassword verifies a password against a salt:hash string.
func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, ":")
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	expectedHash, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}

	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	actualHash := h.Sum(nil)

	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}

// Permissions definitions
const (
	PermOrgRead        = "org:read"
	PermOrgWrite       = "org:write"
	PermEnvRead        = "env:read"
	PermEnvWrite       = "env:write"
	PermWorkloadRead   = "workload:read"
	PermWorkloadWrite  = "workload:write"
	PermPolicyRead     = "policy:read"
	PermPolicyWrite    = "policy:write"
	PermPolicyDeploy   = "policy:deploy"
	PermAuditRead      = "audit:read"
	PermPlatformAdmin  = "platform:admin"
)

var rolePermissions = map[string]map[string]bool{
	models.RolePlatformAdmin: {
		PermOrgRead: true, PermOrgWrite: true,
		PermEnvRead: true, PermEnvWrite: true,
		PermWorkloadRead: true, PermWorkloadWrite: true,
		PermPolicyRead: true, PermPolicyWrite: true, PermPolicyDeploy: true,
		PermAuditRead: true, PermPlatformAdmin: true,
	},
	models.RoleOrgOwner: {
		PermOrgRead: true, PermOrgWrite: true,
		PermEnvRead: true, PermEnvWrite: true,
		PermWorkloadRead: true, PermWorkloadWrite: true,
		PermPolicyRead: true, PermPolicyWrite: true, PermPolicyDeploy: true,
		PermAuditRead: true,
	},
	models.RoleOrgAdmin: {
		PermOrgRead: true, PermOrgWrite: true,
		PermEnvRead: true, PermEnvWrite: true,
		PermWorkloadRead: true, PermWorkloadWrite: true,
		PermPolicyRead: true, PermPolicyWrite: true, PermPolicyDeploy: true,
		PermAuditRead: true,
	},
	models.RoleSecurityAdmin: {
		PermOrgRead: true,
		PermEnvRead: true,
		PermWorkloadRead: true, PermWorkloadWrite: true,
		PermPolicyRead: true, PermPolicyWrite: true,
		PermAuditRead: true,
	},
	models.RolePolicyApprover: {
		PermOrgRead: true,
		PermEnvRead: true,
		PermWorkloadRead: true,
		PermPolicyRead: true, PermPolicyDeploy: true,
		PermAuditRead: true,
	},
	models.RoleAuditor: {
		PermOrgRead: true,
		PermEnvRead: true,
		PermWorkloadRead: true,
		PermPolicyRead: true,
		PermAuditRead: true,
	},
	models.RoleSupportOperator: {
		PermOrgRead: true,
		PermEnvRead: true,
		PermWorkloadRead: true,
		PermPolicyRead: true,
		PermAuditRead: true,
	},
	models.RoleBillingAdmin: {
		PermOrgRead: true,
	},
	models.RoleAutomationClient: {
		PermWorkloadRead:  true,
		PermWorkloadWrite: true,
		PermPolicyRead:    true,
	},
}

// RoleDefinition provides human-readable metadata, description, and permission grant lists for RBAC.
type RoleDefinition struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

var roleCatalog = []RoleDefinition{
	{
		ID:          models.RolePlatformAdmin,
		Name:        "Platform Administrator",
		Description: "Global cluster and multi-tenant administrator with unconstrained capabilities across all resources",
		Permissions: []string{PermOrgRead, PermOrgWrite, PermEnvRead, PermEnvWrite, PermWorkloadRead, PermWorkloadWrite, PermPolicyRead, PermPolicyWrite, PermPolicyDeploy, PermAuditRead, PermPlatformAdmin},
	},
	{
		ID:          models.RoleOrgOwner,
		Name:        "Organization Owner",
		Description: "Primary tenant owner with full access to tenant workloads, environments, policies, and deployments",
		Permissions: []string{PermOrgRead, PermOrgWrite, PermEnvRead, PermEnvWrite, PermWorkloadRead, PermWorkloadWrite, PermPolicyRead, PermPolicyWrite, PermPolicyDeploy, PermAuditRead},
	},
	{
		ID:          models.RoleOrgAdmin,
		Name:        "Organization Administrator",
		Description: "Tenant administrator managing workloads, security policies, and environment infrastructure",
		Permissions: []string{PermOrgRead, PermOrgWrite, PermEnvRead, PermEnvWrite, PermWorkloadRead, PermWorkloadWrite, PermPolicyRead, PermPolicyWrite, PermPolicyDeploy, PermAuditRead},
	},
	{
		ID:          models.RoleSecurityAdmin,
		Name:        "Security Administrator",
		Description: "Zero-trust policy author and workload identity manager. Cannot deploy to production (separation of duties)",
		Permissions: []string{PermOrgRead, PermEnvRead, PermWorkloadRead, PermWorkloadWrite, PermPolicyRead, PermPolicyWrite, PermAuditRead},
	},
	{
		ID:          models.RolePolicyApprover,
		Name:        "Policy Approver",
		Description: "Authorized to approve, deploy, and rollback compiled Envoy policies. Cannot edit policy rules (dual control)",
		Permissions: []string{PermOrgRead, PermEnvRead, PermWorkloadRead, PermPolicyRead, PermPolicyDeploy, PermAuditRead},
	},
	{
		ID:          models.RoleAuditor,
		Name:        "Compliance Auditor",
		Description: "Read-only inspection of workloads, active zero-trust policies, and tamper-resistant audit logs",
		Permissions: []string{PermOrgRead, PermEnvRead, PermWorkloadRead, PermPolicyRead, PermAuditRead},
	},
	{
		ID:          models.RoleSupportOperator,
		Name:        "Support Operator",
		Description: "Read-only diagnostic access to environments, workloads, and policies for issue resolution",
		Permissions: []string{PermOrgRead, PermEnvRead, PermWorkloadRead, PermPolicyRead, PermAuditRead},
	},
	{
		ID:          models.RoleBillingAdmin,
		Name:        "Billing Administrator",
		Description: "Financial visibility into organization subscription plan and quotas",
		Permissions: []string{PermOrgRead},
	},
	{
		ID:          models.RoleAutomationClient,
		Name:        "Automation Client",
		Description: "Machine-to-machine service principal for automated CI/CD workload discovery and policy sync",
		Permissions: []string{PermWorkloadRead, PermWorkloadWrite, PermPolicyRead},
	},
}

// ListRoleDefinitions returns the catalog of all supported RBAC roles.
func ListRoleDefinitions() []RoleDefinition {
	out := make([]RoleDefinition, len(roleCatalog))
	copy(out, roleCatalog)
	return out
}

// GetRoleDefinition returns the definition for a specific role or error if not found.
func GetRoleDefinition(roleID string) (*RoleDefinition, error) {
	for _, r := range roleCatalog {
		if r.ID == roleID {
			return &r, nil
		}
	}
	return nil, fmt.Errorf("role '%s' not found", roleID)
}

// GetRolePermissions returns all permissions granted to a given role.
func GetRolePermissions(role string) []string {
	perms, ok := rolePermissions[role]
	if !ok {
		return nil
	}
	var out []string
	for p, granted := range perms {
		if granted {
			out = append(out, p)
		}
	}
	return out
}

// HasPermission checks if a given role possesses the required permission.
func HasPermission(role, permission string) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	return perms[permission]
}
