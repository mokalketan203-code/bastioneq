package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type OrganizationHandler struct {
	store        database.Store
	tokenManager *auth.TokenManager
}

func NewOrganizationHandler(store database.Store, tokenManager *auth.TokenManager) *OrganizationHandler {
	return &OrganizationHandler{
		store:        store,
		tokenManager: tokenManager,
	}
}

type CreateOrgRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
	Plan string `json:"plan,omitempty"`
}

func (h *OrganizationHandler) CreateOrganization(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req CreateOrgRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Name == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Organization name cannot be empty")
		return
	}
	if !slugRegex.MatchString(req.Slug) || len(req.Slug) < 3 || len(req.Slug) > 50 {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Organization slug must be 3-50 alphanumeric characters with optional single hyphens")
		return
	}

	plan := "starter"
	if req.Plan != "" {
		plan = strings.ToLower(req.Plan)
		if plan != "starter" && plan != "business" && plan != "enterprise" {
			WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Plan must be starter, business, or enterprise")
			return
		}
		if plan != "starter" && !claims.IsPlatformAdmin {
			WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Only platform administrators can provision non-starter plans directly")
			return
		}
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	orgID := hex.EncodeToString(rawID)

	org := &models.Organization{
		ID:     orgID,
		Name:   req.Name,
		Slug:   req.Slug,
		Plan:   plan,
		Status: "active",
	}

	if err := h.store.CreateOrganization(r.Context(), org); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			WriteError(w, r, http.StatusConflict, "SLUG_ALREADY_EXISTS", "Organization slug is already taken")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create organization")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: org.ID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ORGANIZATION_CREATE",
		ResourceType:   "organization",
		ResourceID:     org.ID,
		Payload: map[string]interface{}{
			"name": org.Name,
			"slug": org.Slug,
			"plan": org.Plan,
		},
	})

	WriteJSON(w, http.StatusCreated, org)
}

func (h *OrganizationHandler) ListOrganizations(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if claims.IsPlatformAdmin {
		orgs, err := h.store.ListOrganizations(r.Context())
		if err != nil {
			WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list organizations")
			return
		}
		WriteJSON(w, http.StatusOK, orgs)
		return
	}

	// Non-platform admin only gets their bound organization
	if claims.OrganizationID == "" {
		WriteJSON(w, http.StatusOK, []*models.Organization{})
		return
	}

	org, err := h.store.GetOrganization(r.Context(), claims.OrganizationID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteJSON(w, http.StatusOK, []*models.Organization{})
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch organization")
		return
	}

	WriteJSON(w, http.StatusOK, []*models.Organization{org})
}

func (h *OrganizationHandler) GetOrganization(w http.ResponseWriter, r *http.Request, orgID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	// Cross-tenant protection: non-platform admin can only access their own organization
	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	org, err := h.store.GetOrganization(r.Context(), orgID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch organization")
		return
	}

	WriteJSON(w, http.StatusOK, org)
}

// -------------------------------------------------------------------------------------------------
// Sprint 3: Team Members Management
// -------------------------------------------------------------------------------------------------

func (h *OrganizationHandler) ListMembers(w http.ResponseWriter, r *http.Request, orgID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	members, err := h.store.ListOrganizationMembers(r.Context(), orgID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve organization members")
		return
	}

	WriteJSON(w, http.StatusOK, members)
}

type UpdateMemberRoleRequest struct {
	Role string `json:"role"`
}

func (h *OrganizationHandler) UpdateMemberRole(w http.ResponseWriter, r *http.Request, orgID, targetUserID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	var req UpdateMemberRoleRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed JSON body")
		return
	}

	req.Role = strings.TrimSpace(req.Role)
	if _, err := auth.GetRoleDefinition(req.Role); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Requested role does not exist in RBAC catalog")
		return
	}

	if req.Role == models.RolePlatformAdmin && !claims.IsPlatformAdmin {
		WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Only platform administrators can assign the platform_admin role")
		return
	}

	existingMem, err := h.store.GetOrganizationMembership(r.Context(), orgID, targetUserID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to inspect membership")
		return
	}

	// Safeguard: Cannot demote the last remaining org_owner
	if existingMem.RoleID == models.RoleOrgOwner && req.Role != models.RoleOrgOwner {
		allMembers, _ := h.store.ListOrganizationMembers(r.Context(), orgID)
		ownerCount := 0
		for _, m := range allMembers {
			if m.RoleID == models.RoleOrgOwner {
				ownerCount++
			}
		}
		if ownerCount <= 1 {
			WriteError(w, r, http.StatusBadRequest, "OPERATION_FORBIDDEN", "Cannot demote the last remaining organization owner")
			return
		}
	}

	if err := h.store.UpdateOrganizationMembershipRole(r.Context(), orgID, targetUserID, req.Role); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update member role")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: orgID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ORGANIZATION_MEMBER_ROLE_UPDATE",
		ResourceType:   "organization_membership",
		ResourceID:     existingMem.ID,
		Payload: map[string]interface{}{
			"target_user_id": targetUserID,
			"old_role":       existingMem.RoleID,
			"new_role":       req.Role,
		},
	})

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "updated",
		"user_id":        targetUserID,
		"role":           req.Role,
		"membership_id": existingMem.ID,
	})
}

func (h *OrganizationHandler) RemoveMember(w http.ResponseWriter, r *http.Request, orgID, targetUserID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	existingMem, err := h.store.GetOrganizationMembership(r.Context(), orgID, targetUserID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organization member not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to inspect membership")
		return
	}

	// Safeguard: Cannot remove the last remaining org_owner
	if existingMem.RoleID == models.RoleOrgOwner {
		allMembers, _ := h.store.ListOrganizationMembers(r.Context(), orgID)
		ownerCount := 0
		for _, m := range allMembers {
			if m.RoleID == models.RoleOrgOwner {
				ownerCount++
			}
		}
		if ownerCount <= 1 {
			WriteError(w, r, http.StatusBadRequest, "OPERATION_FORBIDDEN", "Cannot remove the last remaining organization owner")
			return
		}
	}

	if err := h.store.DeleteOrganizationMembership(r.Context(), orgID, targetUserID); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to remove organization member")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: orgID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ORGANIZATION_MEMBER_REMOVE",
		ResourceType:   "organization_membership",
		ResourceID:     existingMem.ID,
		Payload: map[string]interface{}{
			"removed_user_id": targetUserID,
			"role":            existingMem.RoleID,
		},
	})

	w.WriteHeader(http.StatusNoContent)
}

// -------------------------------------------------------------------------------------------------
// Sprint 3: Team Invitations
// -------------------------------------------------------------------------------------------------

type CreateInvitationRequest struct {
	Email  string `json:"email"`
	RoleID string `json:"role_id"`
}

func (h *OrganizationHandler) CreateInvitation(w http.ResponseWriter, r *http.Request, orgID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	var req CreateInvitationRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed JSON body")
		return
	}

	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.RoleID = strings.TrimSpace(req.RoleID)

	if !strings.Contains(req.Email, "@") || !strings.Contains(req.Email, ".") {
		WriteError(w, r, http.StatusBadRequest, "INVALID_EMAIL", "A valid email address is required")
		return
	}

	if _, err := auth.GetRoleDefinition(req.RoleID); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Requested role does not exist in RBAC catalog")
		return
	}

	if req.RoleID == models.RolePlatformAdmin && !claims.IsPlatformAdmin {
		WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Only platform administrators can invite platform_admin members")
		return
	}

	// Check if already a member
	existingUser, err := h.store.GetUserByEmail(r.Context(), req.Email)
	if err == nil && existingUser != nil {
		existingMem, _ := h.store.GetOrganizationMembership(r.Context(), orgID, existingUser.ID)
		if existingMem != nil {
			WriteError(w, r, http.StatusConflict, "ALREADY_MEMBER", "A user with this email is already a member of this organization")
			return
		}
	}

	// Generate 32-byte crypto token
	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)
	tokenStr := hex.EncodeToString(tokenBytes)

	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)
	invID := hex.EncodeToString(idBytes)

	now := time.Now().UTC()
	inv := &models.Invitation{
		ID:             invID,
		OrganizationID: orgID,
		Email:          req.Email,
		RoleID:         req.RoleID,
		Token:          tokenStr,
		InvitedBy:      claims.UserID,
		Status:         "pending",
		ExpiresAt:      now.Add(7 * 24 * time.Hour), // 7 days expiration
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := h.store.CreateInvitation(r.Context(), inv); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create invitation")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: orgID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ORGANIZATION_INVITATION_CREATE",
		ResourceType:   "invitation",
		ResourceID:     inv.ID,
		Payload: map[string]interface{}{
			"email":   inv.Email,
			"role_id": inv.RoleID,
		},
	})

	WriteJSON(w, http.StatusCreated, inv)
}

func (h *OrganizationHandler) ListInvitations(w http.ResponseWriter, r *http.Request, orgID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	invitations, err := h.store.ListOrganizationInvitations(r.Context(), orgID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve invitations")
		return
	}

	canManageInvites := claims.IsPlatformAdmin || auth.HasPermission(claims.Role, auth.PermOrgWrite)
	sanitized := make([]*models.Invitation, 0, len(invitations))
	for _, inv := range invitations {
		copyInv := *inv
		if !canManageInvites {
			copyInv.Token = ""
		}
		sanitized = append(sanitized, &copyInv)
	}

	WriteJSON(w, http.StatusOK, sanitized)
}

func (h *OrganizationHandler) RevokeInvitation(w http.ResponseWriter, r *http.Request, orgID, invID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
		return
	}

	inv, err := h.store.GetInvitation(r.Context(), orgID, invID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "INVITATION_NOT_FOUND", "Invitation not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to inspect invitation")
		return
	}

	inv.Status = "revoked"
	if err := h.store.UpdateInvitation(r.Context(), inv); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to revoke invitation")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: orgID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ORGANIZATION_INVITATION_REVOKE",
		ResourceType:   "invitation",
		ResourceID:     inv.ID,
		Payload: map[string]interface{}{
			"email": inv.Email,
		},
	})

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "revoked",
		"message": "Invitation successfully revoked",
	})
}

// GetInvitationByToken returns invitation metadata for public landing/validation.
func (h *OrganizationHandler) GetInvitationByToken(w http.ResponseWriter, r *http.Request, token string) {
	inv, err := h.store.GetInvitationByToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "INVITATION_NOT_FOUND", "Invitation link is invalid or expired")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify invitation")
		return
	}

	if time.Now().UTC().After(inv.ExpiresAt) {
		inv.Status = "expired"
		_ = h.store.UpdateInvitation(r.Context(), inv)
		WriteError(w, r, http.StatusGone, "INVITATION_EXPIRED", "Invitation link has expired")
		return
	}

	if inv.Status != "pending" {
		WriteError(w, r, http.StatusBadRequest, "INVITATION_INACTIVE", "Invitation is no longer pending ("+inv.Status+")")
		return
	}

	org, _ := h.store.GetOrganization(r.Context(), inv.OrganizationID)
	orgName := "SecureMesh Organization"
	if org != nil {
		orgName = org.Name
	}

	roleDef, _ := auth.GetRoleDefinition(inv.RoleID)
	roleTitle := inv.RoleID
	if roleDef != nil {
		roleTitle = roleDef.Name
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"id":                inv.ID,
		"organization_id":   inv.OrganizationID,
		"organization_name": orgName,
		"email":             inv.Email,
		"role_id":           inv.RoleID,
		"role_title":        roleTitle,
		"status":            inv.Status,
		"expires_at":        inv.ExpiresAt,
	})
}

type AcceptInvitationRequest struct {
	FullName string `json:"full_name,omitempty"`
	Password string `json:"password,omitempty"`
}

// AcceptInvitation allows a user (authenticated or newly registering) to accept an invitation.
func (h *OrganizationHandler) AcceptInvitation(w http.ResponseWriter, r *http.Request, token string) {
	inv, err := h.store.GetInvitationByToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "INVITATION_NOT_FOUND", "Invitation link is invalid or expired")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify invitation")
		return
	}

	if time.Now().UTC().After(inv.ExpiresAt) {
		inv.Status = "expired"
		_ = h.store.UpdateInvitation(r.Context(), inv)
		WriteError(w, r, http.StatusGone, "INVITATION_EXPIRED", "Invitation link has expired")
		return
	}

	if inv.Status != "pending" {
		WriteError(w, r, http.StatusBadRequest, "INVITATION_INACTIVE", "Invitation is already "+inv.Status)
		return
	}

	claims := middleware.GetClaims(r.Context())
	var targetUserID string
	var targetUser *models.User

	if claims != nil {
		// Logged in user accepting invitation: strictly enforce that authenticated user's email matches invitation email
		targetUserID = claims.UserID
		targetUser, _ = h.store.GetUser(r.Context(), targetUserID)
		if targetUser == nil || !strings.EqualFold(strings.TrimSpace(targetUser.Email), strings.TrimSpace(inv.Email)) {
			WriteError(w, r, http.StatusForbidden, "INVITATION_EMAIL_MISMATCH", "This invitation was issued for a different email address")
			return
		}
	} else {
		// Unauthenticated user accepting invitation
		var req AcceptInvitationRequest
		if err := ReadJSON(r, &req); err != nil {
			WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed JSON body")
			return
		}

		existingUser, err := h.store.GetUserByEmail(r.Context(), inv.Email)
		if err == nil && existingUser != nil {
			// Existing user: verify password
			if req.Password == "" || len(req.Password) > 128 || !auth.VerifyPassword(req.Password, existingUser.PasswordHash) {
				WriteError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Incorrect password for existing account")
				return
			}
			targetUserID = existingUser.ID
			targetUser = existingUser
		} else {
			// New user registration
			req.FullName = strings.TrimSpace(req.FullName)
			if req.FullName == "" {
				WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Full name is required")
				return
			}
			if len(req.Password) < 8 || len(req.Password) > 128 {
				WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Password must be between 8 and 128 characters")
				return
			}

			hashed, err := auth.HashPassword(req.Password)
			if err != nil {
				WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to secure password")
				return
			}

			rawUID := make([]byte, 16)
			_, _ = rand.Read(rawUID)
			newUID := hex.EncodeToString(rawUID)

			targetUser = &models.User{
				ID:           newUID,
				Email:        inv.Email,
				PasswordHash: hashed,
				FullName:     req.FullName,
				Status:       "active",
			}
			if err := h.store.CreateUser(r.Context(), targetUser); err != nil {
				WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create user account")
				return
			}
			targetUserID = targetUser.ID
		}
	}

	// Verify not already member
	existingMem, _ := h.store.GetOrganizationMembership(r.Context(), inv.OrganizationID, targetUserID)
	if existingMem != nil {
		inv.Status = "accepted"
		_ = h.store.UpdateInvitation(r.Context(), inv)
		WriteError(w, r, http.StatusConflict, "ALREADY_MEMBER", "You are already a member of this organization")
		return
	}

	// Create membership
	memBytes := make([]byte, 16)
	_, _ = rand.Read(memBytes)
	memID := hex.EncodeToString(memBytes)

	newMem := &models.OrganizationMembership{
		ID:             memID,
		OrganizationID: inv.OrganizationID,
		UserID:         targetUserID,
		RoleID:         inv.RoleID,
	}
	if err := h.store.CreateOrganizationMembership(r.Context(), newMem); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to add member to organization")
		return
	}

	// Mark invitation accepted
	inv.Status = "accepted"
	_ = h.store.UpdateInvitation(r.Context(), inv)

	// Issue JWT Session Token
	var tokenStr string
	if h.tokenManager != nil {
		isPlat := false
		if targetUser != nil {
			isPlat = targetUser.IsPlatformAdmin
		}
		tokenStr, _ = h.tokenManager.GenerateToken(targetUserID, inv.OrganizationID, inv.RoleID, isPlat, 24*time.Hour)
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: inv.OrganizationID,
		ActorID:        targetUserID,
		ActorRole:      inv.RoleID,
		Action:         "ORGANIZATION_INVITATION_ACCEPT",
		ResourceType:   "organization_membership",
		ResourceID:     newMem.ID,
		Payload: map[string]interface{}{
			"email":   inv.Email,
			"role_id": inv.RoleID,
		},
	})

	org, _ := h.store.GetOrganization(r.Context(), inv.OrganizationID)

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":          "accepted",
		"message":         "Successfully joined organization",
		"access_token":    tokenStr,
		"token_type":      "Bearer",
		"organization":    org,
		"role":            inv.RoleID,
		"user":            targetUser,
	})
}
