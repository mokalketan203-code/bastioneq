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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securemesh/securemesh/internal/models"
	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidToken   = errors.New("invalid or malformed token")
	ErrTokenExpired   = errors.New("token has expired")
	ErrTokenRevoked   = errors.New("token has been revoked")
	ErrUnauthorized   = errors.New("unauthorized")
	ErrForbidden      = errors.New("permission denied for current role")
)

// Claims represents authenticated caller claims in SecureMesh.
type Claims struct {
	JTI             string `json:"jti,omitempty"`
	UserID          string `json:"sub"`
	OrganizationID  string `json:"org_id,omitempty"`
	Role            string `json:"role"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
	IssuedAt        int64  `json:"iat"`
	ExpiresAt       int64  `json:"exp"`
	Issuer          string `json:"iss"`
}

// TokenManager handles generation, cryptographic verification, and revocation of JWT tokens.
type TokenManager struct {
	secret  []byte
	issuer  string
	mu      sync.RWMutex
	revoked map[string]int64 // jti -> expiry unix timestamp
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
		secret:  []byte(secret),
		issuer:  issuer,
		revoked: make(map[string]int64),
	}, nil
}

// GenerateToken creates an HMAC-SHA256 signed JWT with a unique JTI.
func (tm *TokenManager) GenerateToken(userID string, orgID string, role string, isPlatformAdmin bool, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	jtiBytes := make([]byte, 16)
	_, _ = rand.Read(jtiBytes)

	claims := Claims{
		JTI:             hex.EncodeToString(jtiBytes),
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

// VerifyToken validates header algorithm, cryptographic signature, issuer, expiration, and revocation status.
func (tm *TokenManager) VerifyToken(tokenString string) (*Claims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, ErrInvalidToken
	}
	if header.Alg != "HS256" || (header.Typ != "" && !strings.EqualFold(header.Typ, "JWT")) {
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

	if claims.Issuer != "" && claims.Issuer != tm.issuer {
		return nil, ErrInvalidToken
	}

	if time.Now().UTC().Unix() > claims.ExpiresAt {
		return nil, ErrTokenExpired
	}

	if claims.JTI != "" && tm.IsRevoked(claims.JTI) {
		return nil, ErrTokenRevoked
	}

	return &claims, nil
}

// RevokeToken marks a valid JWT's JTI as revoked until its natural expiration.
func (tm *TokenManager) RevokeToken(tokenString string) error {
	claims, err := tm.VerifyToken(tokenString)
	if err != nil {
		if errors.Is(err, ErrTokenRevoked) || errors.Is(err, ErrTokenExpired) {
			return nil
		}
		return err
	}
	if claims.JTI == "" {
		return nil
	}

	now := time.Now().UTC().Unix()
	tm.mu.Lock()
	defer tm.mu.Unlock()
	// Prune expired revocations opportunistically
	for k, exp := range tm.revoked {
		if exp < now {
			delete(tm.revoked, k)
		}
	}
	tm.revoked[claims.JTI] = claims.ExpiresAt
	return nil
}

// IsRevoked checks if a token ID (JTI) has been explicitly revoked.
func (tm *TokenManager) IsRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	now := time.Now().UTC().Unix()
	tm.mu.RLock()
	exp, exists := tm.revoked[jti]
	tm.mu.RUnlock()
	if !exists {
		return false
	}
	return exp >= now
}

const (
	argon2Time    uint32 = 3
	argon2Memory  uint32 = 64 * 1024 // 64 MiB
	argon2Threads uint8  = 2
	argon2KeyLen  uint32 = 32
)

// HashPassword hashes a password using OWASP-recommended Argon2id with a 16-byte CSPRNG salt.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a password against an Argon2id PHC string (or legacy dev salt:sha256).
func VerifyPassword(password, stored string) bool {
	if strings.HasPrefix(stored, "$argon2id$") {
		return verifyArgon2id(password, stored)
	}
	// Legacy fallback only for pre-seeded dev/test records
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

func verifyArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var mem, iter uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false
		}
		switch pair[0] {
		case "m":
			mem = uint32(v)
		case "t":
			iter = uint32(v)
		case "p":
			threads = uint8(v)
		}
	}
	if mem == 0 || iter == 0 || threads == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	actualHash := argon2.IDKey([]byte(password), salt, iter, mem, threads, uint32(len(expectedHash)))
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
