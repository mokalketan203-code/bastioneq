package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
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

	env, err := h.store.GetEnvironment(r.Context(), claims.OrganizationID, envID)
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
