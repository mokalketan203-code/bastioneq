package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

func hashPayload(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

type loginAttempt struct {
	failures  int
	lockedEnd time.Time
	resetAt   time.Time
}

type AuthHandler struct {
	store        database.Store
	tokenManager *auth.TokenManager
	mu           sync.Mutex
	attempts     map[string]*loginAttempt
}

func NewAuthHandler(store database.Store, tokenManager *auth.TokenManager) *AuthHandler {
	return &AuthHandler{
		store:        store,
		tokenManager: tokenManager,
		attempts:     make(map[string]*loginAttempt),
	}
}

func (h *AuthHandler) checkLoginAllowed(key string) bool {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	att, exists := h.attempts[key]
	if !exists {
		return true
	}
	if !att.lockedEnd.IsZero() && now.Before(att.lockedEnd) {
		return false
	}
	if now.After(att.resetAt) {
		delete(h.attempts, key)
		return true
	}
	return true
}

func (h *AuthHandler) recordLoginFailure(key string) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.attempts) > 10000 {
		for k, v := range h.attempts {
			if now.After(v.resetAt) && now.After(v.lockedEnd) {
				delete(h.attempts, k)
			}
		}
	}
	att, exists := h.attempts[key]
	if !exists || now.After(att.resetAt) {
		att = &loginAttempt{resetAt: now.Add(15 * time.Minute)}
		h.attempts[key] = att
	}
	att.failures++
	if att.failures >= 10 {
		att.lockedEnd = now.Add(15 * time.Minute)
	}
}

func (h *AuthHandler) clearLoginFailures(key string) {
	h.mu.Lock()
	delete(h.attempts, key)
	h.mu.Unlock()
}

type RegisterRequest struct {
	Email            string `json:"email"`
	Password         string `json:"password"`
	FullName         string `json:"full_name"`
	OrganizationName string `json:"organization_name,omitempty"`
	Plan             string `json:"plan,omitempty"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type AuthResponse struct {
	AccessToken  string               `json:"access_token"`
	TokenType    string               `json:"token_type"`
	ExpiresIn    int64                `json:"expires_in"`
	User         *models.User         `json:"user"`
	Organization *models.Organization `json:"organization"`
	Role         string               `json:"role"`
}

type UserProfileResponse struct {
	User            *models.User           `json:"user"`
	Organization    *models.Organization   `json:"organization,omitempty"`
	Organizations   []*models.Organization `json:"organizations,omitempty"`
	Role            string                 `json:"role"`
	IsPlatformAdmin bool                   `json:"is_platform_admin"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitizeSlug(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if len(slug) < 3 {
		slug = slug + "-org"
	}
	if len(slug) > 40 {
		slug = slug[:40]
	}
	return slug
}

// Register registers a new user, creates their primary organization and default environment,
// grants them the org_owner role, and issues a 24-hour JWT token.
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	var req RegisterRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !emailRegex.MatchString(email) {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "A valid email address is required")
		return
	}

	if len(req.Password) < 8 || len(req.Password) > 128 {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Password must be between 8 and 128 characters long")
		return
	}

	fullName := strings.TrimSpace(req.FullName)
	if fullName == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Full name is required")
		return
	}

	// Check if user already exists
	existingUser, err := h.store.GetUserByEmail(r.Context(), email)
	if err == nil && existingUser != nil {
		WriteError(w, r, http.StatusConflict, "EMAIL_ALREADY_EXISTS", "A user with this email address already exists")
		return
	}

	// Hash password
	pwdHash, err := auth.HashPassword(req.Password)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to secure password")
		return
	}

	now := time.Now().UTC()
	userID := fmt.Sprintf("usr-%s", randomHex(8))
	user := &models.User{
		ID:              userID,
		Email:           email,
		PasswordHash:    pwdHash,
		FullName:        fullName,
		IsPlatformAdmin: false,
		Status:          "active",
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if err := h.store.CreateUser(r.Context(), user); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			WriteError(w, r, http.StatusConflict, "EMAIL_ALREADY_EXISTS", "A user with this email address already exists")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Failed to create user record")
		return
	}

	// Organization creation
	orgName := strings.TrimSpace(req.OrganizationName)
	if orgName == "" {
		orgName = fmt.Sprintf("%s's Org", fullName)
	}

	// Public self-registration always initializes on the starter tier to prevent billing/quota bypass.
	plan := "starter"

	baseSlug := sanitizeSlug(orgName)
	orgSlug := baseSlug
	orgID := fmt.Sprintf("org-%s", randomHex(8))

	org := &models.Organization{
		ID:        orgID,
		Name:      orgName,
		Slug:      orgSlug,
		Plan:      plan,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}

	// If slug exists, append random suffix
	if err := h.store.CreateOrganization(r.Context(), org); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			org.Slug = fmt.Sprintf("%s-%s", baseSlug, randomHex(3))
			if err2 := h.store.CreateOrganization(r.Context(), org); err2 != nil {
				WriteError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Failed to create organization")
				return
			}
		} else {
			WriteError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Failed to create organization")
			return
		}
	}

	// Default Environment for newly created tenant
	envID := fmt.Sprintf("env-%s", randomHex(8))
	env := &models.Environment{
		ID:             envID,
		OrganizationID: org.ID,
		Name:           "production",
		TrustDomain:    fmt.Sprintf("%s.securemesh", org.Slug),
		Description:    "Default production environment",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	_ = h.store.CreateEnvironment(r.Context(), env)

	// User Organization Membership
	membershipID := fmt.Sprintf("mem-%s", randomHex(8))
	membership := &models.OrganizationMembership{
		ID:             membershipID,
		OrganizationID: org.ID,
		UserID:         user.ID,
		RoleID:         models.RoleOrgOwner,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := h.store.CreateOrganizationMembership(r.Context(), membership); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Failed to assign organization membership")
		return
	}

	// Generate JWT Token
	token, err := h.tokenManager.GenerateToken(user.ID, org.ID, models.RoleOrgOwner, user.IsPlatformAdmin, 24*time.Hour)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "TOKEN_ERROR", "Failed to generate authentication token")
		return
	}

	// Record audit event
	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: org.ID,
		ActorID:        user.ID,
		ActorRole:      models.RoleOrgOwner,
		Action:         "USER_REGISTER",
		ResourceType:   "user",
		ResourceID:     user.ID,
		PayloadHash:    hashPayload(fmt.Sprintf("registered user %s in org %s", user.Email, org.Name)),
		Payload: map[string]interface{}{
			"email":     user.Email,
			"org_name":  org.Name,
			"org_id":    org.ID,
			"full_name": user.FullName,
		},
	})

	WriteJSON(w, http.StatusCreated, AuthResponse{
		AccessToken:  token,
		TokenType:    "Bearer",
		ExpiresIn:    86400,
		User:         user,
		Organization: org,
		Role:         models.RoleOrgOwner,
	})
}

// Login verifies credentials, resolves the user's primary organization, and issues a JWT token.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	var req LoginRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || req.Password == "" || len(req.Password) > 128 {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Email and valid password are required")
		return
	}

	attemptKey := email + "|" + middleware.ExtractClientIP(r)
	if !h.checkLoginAllowed(attemptKey) {
		WriteError(w, r, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED", "Too many failed login attempts. Please wait 15 minutes before retrying.")
		return
	}

	user, err := h.store.GetUserByEmail(r.Context(), email)
	if err != nil || user == nil || user.Status != "active" {
		h.recordLoginFailure(attemptKey)
		WriteError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	if !auth.VerifyPassword(req.Password, user.PasswordHash) {
		h.recordLoginFailure(attemptKey)
		WriteError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}
	h.clearLoginFailures(attemptKey)

	// Resolve user's organizations
	orgs, err := h.store.ListUserOrganizations(r.Context(), user.ID)
	var primaryOrg *models.Organization
	userRole := models.RoleOrgAdmin
	orgID := ""

	if err == nil && len(orgs) > 0 {
		primaryOrg = orgs[0]
		orgID = primaryOrg.ID

		mem, err := h.store.GetOrganizationMembership(r.Context(), primaryOrg.ID, user.ID)
		if err == nil && mem != nil {
			userRole = mem.RoleID
		}
	} else if user.IsPlatformAdmin {
		userRole = models.RolePlatformAdmin
	}

	token, err := h.tokenManager.GenerateToken(user.ID, orgID, userRole, user.IsPlatformAdmin, 24*time.Hour)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "TOKEN_ERROR", "Failed to generate authentication token")
		return
	}

	if orgID != "" {
		_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
			OrganizationID: orgID,
			ActorID:        user.ID,
			ActorRole:      userRole,
			Action:         "USER_LOGIN",
			ResourceType:   "user",
			ResourceID:     user.ID,
			IPAddress:      middleware.ExtractClientIP(r),
			Payload: map[string]interface{}{
				"email": user.Email,
				"role":  userRole,
			},
		})
	}

	WriteJSON(w, http.StatusOK, AuthResponse{
		AccessToken:  token,
		TokenType:    "Bearer",
		ExpiresIn:    86400,
		User:         user,
		Organization: primaryOrg,
		Role:         userRole,
	})
}

// Me returns the authenticated user's profile and active organization context.
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	user, err := h.store.GetUser(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "User record not found")
		return
	}

	userOrgs, _ := h.store.ListUserOrganizations(r.Context(), user.ID)

	var currentOrg *models.Organization
	if claims.OrganizationID != "" {
		currentOrg, _ = h.store.GetOrganization(r.Context(), claims.OrganizationID)
	} else if len(userOrgs) > 0 {
		currentOrg = userOrgs[0]
	}

	WriteJSON(w, http.StatusOK, UserProfileResponse{
		User:            user,
		Organization:    currentOrg,
		Organizations:   userOrgs,
		Role:            claims.Role,
		IsPlatformAdmin: claims.IsPlatformAdmin,
	})
}

// ListRoles returns the registry of supported RBAC roles and their associated permissions.
func (h *AuthHandler) ListRoles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	WriteJSON(w, http.StatusOK, auth.ListRoleDefinitions())
}

type SwitchRoleRequest struct {
	Role string `json:"role"`
}

// SwitchRole allows an authenticated operator to switch their active session role.
// If the caller is an org owner, org admin, or platform admin, they can evaluate any role in the tenant context.
func (h *AuthHandler) SwitchRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req SwitchRoleRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	targetRole := strings.TrimSpace(req.Role)
	roleDef, err := auth.GetRoleDefinition(targetRole)
	if err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_ROLE", fmt.Sprintf("Role '%s' is not a recognized SecureMesh role", targetRole))
		return
	}

	user, err := h.store.GetUser(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "User not found")
		return
	}

	// Verify tenant context
	var targetOrg *models.Organization
	if claims.OrganizationID != "" {
		targetOrg, err = h.store.GetOrganization(r.Context(), claims.OrganizationID)
		if err != nil {
			WriteError(w, r, http.StatusNotFound, "ORG_NOT_FOUND", "Active organization not found")
			return
		}

		// Ensure user has valid membership
		mem, err := h.store.GetOrganizationMembership(r.Context(), claims.OrganizationID, user.ID)
		if err != nil && !user.IsPlatformAdmin {
			WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "User is not a member of the active organization")
			return
		}

		// If user is not platform admin, org owner, or org admin, they can only switch to their actual membership role
		if !user.IsPlatformAdmin && mem != nil && mem.RoleID != models.RoleOrgOwner && mem.RoleID != models.RoleOrgAdmin {
			if targetRole != mem.RoleID {
				WriteError(w, r, http.StatusForbidden, "FORBIDDEN", fmt.Sprintf("User cannot assume role '%s'; user is assigned '%s'", targetRole, mem.RoleID))
				return
			}
		}
	}

	// Generate new token with requested role
	token, err := h.tokenManager.GenerateToken(user.ID, claims.OrganizationID, roleDef.ID, user.IsPlatformAdmin, 24*time.Hour)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "TOKEN_ERROR", "Failed to issue new session token")
		return
	}

	WriteJSON(w, http.StatusOK, AuthResponse{
		AccessToken:  token,
		TokenType:    "Bearer",
		ExpiresIn:    86400,
		User:         user,
		Organization: targetOrg,
		Role:         roleDef.ID,
	})
}

// Logout revokes the caller's active JWT session token so it cannot be reused.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	authHeader := r.Header.Get("Authorization")
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		_ = h.tokenManager.RevokeToken(parts[1])
	}

	if claims.OrganizationID != "" {
		_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
			OrganizationID: claims.OrganizationID,
			ActorID:        claims.UserID,
			ActorRole:      claims.Role,
			Action:         "USER_LOGOUT",
			ResourceType:   "session",
			ResourceID:     claims.JTI,
			IPAddress:      middleware.ExtractClientIP(r),
			Payload: map[string]interface{}{
				"revoked": true,
			},
		})
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "logged_out",
		"message": "Session token revoked successfully",
	})
}
