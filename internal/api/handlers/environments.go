package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/licensing"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/spiffe"
)

type EnvironmentHandler struct {
	store database.Store
}

func NewEnvironmentHandler(store database.Store) *EnvironmentHandler {
	return &EnvironmentHandler{store: store}
}

type CreateEnvRequest struct {
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	TrustDomain    string `json:"trust_domain"`
	Description    string `json:"description,omitempty"`
}

func (h *EnvironmentHandler) CreateEnvironment(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req CreateEnvRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.TrustDomain = strings.TrimSpace(req.TrustDomain)

	// Validate target organization scope
	if !claims.IsPlatformAdmin && claims.OrganizationID != req.OrganizationID {
		WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot create environment in another organization")
		return
	}

	if req.Name == "" || req.TrustDomain == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Environment name and trust_domain are required")
		return
	}

	if err := spiffe.ValidateTrustDomain(req.TrustDomain); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_TRUST_DOMAIN", "Trust domain validation failed: "+err.Error())
		return
	}

	// Enforce organization environment quota
	org, orgErr := h.store.GetOrganization(r.Context(), req.OrganizationID)
	plan := "starter"
	if orgErr == nil && org != nil && org.Plan != "" {
		plan = org.Plan
	}
	existingEnvs, listErr := h.store.ListEnvironments(r.Context(), req.OrganizationID)
	if listErr == nil {
		if quotaErr := licensing.CheckEnvironmentQuota(plan, len(existingEnvs)); quotaErr != nil {
			WriteError(w, r, http.StatusForbidden, "QUOTA_EXCEEDED", quotaErr.Error())
			return
		}
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	envID := hex.EncodeToString(rawID)

	env := &models.Environment{
		ID:             envID,
		OrganizationID: req.OrganizationID,
		Name:           req.Name,
		TrustDomain:    req.TrustDomain,
		Description:    req.Description,
	}

	if err := h.store.CreateEnvironment(r.Context(), env); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			WriteError(w, r, http.StatusConflict, "NAME_ALREADY_EXISTS", "Environment name already exists in organization")
			return
		}
		if errors.Is(err, database.ErrNotFound) {
			WriteError(w, r, http.StatusNotFound, "ORG_NOT_FOUND", "Specified organization does not exist")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create environment")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: env.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ENVIRONMENT_CREATE",
		ResourceType:   "environment",
		ResourceID:     env.ID,
		Payload: map[string]interface{}{
			"name":         env.Name,
			"trust_domain": env.TrustDomain,
		},
	})

	WriteJSON(w, http.StatusCreated, env)
}

func (h *EnvironmentHandler) ListEnvironments(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	orgID := r.URL.Query().Get("organization_id")
	if orgID == "" {
		orgID = claims.OrganizationID
	}

	// Cross-tenant protection: non-platform admin cannot query another organization's environments
	if !claims.IsPlatformAdmin && claims.OrganizationID != orgID {
		WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot access environments of another organization")
		return
	}

	envs, err := h.store.ListEnvironments(r.Context(), orgID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list environments")
		return
	}

	WriteJSON(w, http.StatusOK, envs)
}

func (h *EnvironmentHandler) GetEnvironment(w http.ResponseWriter, r *http.Request, envID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, envID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Environment not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch environment")
		return
	}

	WriteJSON(w, http.StatusOK, env)
}

type UpdateEnvRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	TrustDomain string `json:"trust_domain,omitempty"`
}

func (h *EnvironmentHandler) UpdateEnvironment(w http.ResponseWriter, r *http.Request, envID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req UpdateEnvRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Environment name cannot be empty")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, envID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Environment not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	// Trust domain immutability protection
	if req.TrustDomain != "" && req.TrustDomain != env.TrustDomain {
		WriteError(w, r, http.StatusBadRequest, "TRUST_DOMAIN_IMMUTABLE", "Trust domain cannot be modified after environment creation")
		return
	}

	env.Name = req.Name
	env.Description = req.Description

	if err := h.store.UpdateEnvironment(r.Context(), env); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			WriteError(w, r, http.StatusConflict, "NAME_ALREADY_EXISTS", "Environment name already exists in organization")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update environment")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: env.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ENVIRONMENT_UPDATE",
		ResourceType:   "environment",
		ResourceID:     env.ID,
		Payload: map[string]interface{}{
			"name":        env.Name,
			"description": env.Description,
		},
	})

	WriteJSON(w, http.StatusOK, env)
}

func (h *EnvironmentHandler) DeleteEnvironment(w http.ResponseWriter, r *http.Request, envID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, envID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Environment not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	// Protection 1: Prevent deletion of sole remaining environment
	allEnvs, err := h.store.ListEnvironments(r.Context(), env.OrganizationID)
	if err == nil && len(allEnvs) <= 1 {
		WriteError(w, r, http.StatusBadRequest, "OPERATION_FORBIDDEN", "Cannot delete the organization's sole remaining environment")
		return
	}

	// Protection 2: Check active workloads
	workloads, _ := h.store.ListWorkloads(r.Context(), env.OrganizationID, envID)
	if len(workloads) > 0 && r.URL.Query().Get("force") != "true" {
		WriteError(w, r, http.StatusConflict, "ENVIRONMENT_NOT_EMPTY", fmt.Sprintf("Environment contains %d active workloads. Delete workloads or pass ?force=true", len(workloads)))
		return
	}

	if err := h.store.DeleteEnvironment(r.Context(), env.OrganizationID, envID); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete environment")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: env.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ENVIRONMENT_DELETE",
		ResourceType:   "environment",
		ResourceID:     env.ID,
		Payload: map[string]interface{}{
			"name":         env.Name,
			"trust_domain": env.TrustDomain,
		},
	})

	w.WriteHeader(http.StatusNoContent)
}
