package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/licensing"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/spiffe"
)

type WorkloadHandler struct {
	store database.Store
}

func NewWorkloadHandler(store database.Store) *WorkloadHandler {
	return &WorkloadHandler{store: store}
}

type CreateWorkloadRequest struct {
	EnvironmentID string `json:"environment_id"`
	Name          string `json:"name"`
	SPIFFEID      string `json:"spiffe_id"`
}

func (h *WorkloadHandler) CreateWorkload(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req CreateWorkloadRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.SPIFFEID = strings.TrimSpace(req.SPIFFEID)

	if req.EnvironmentID == "" || req.Name == "" || req.SPIFFEID == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "environment_id, name, and spiffe_id are required")
		return
	}

	// Verify environment belongs to caller's organization
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, req.EnvironmentID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "ENV_NOT_FOUND", "Environment not found in organization")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	// Enforce organization workload quota
	org, orgErr := h.store.GetOrganization(r.Context(), env.OrganizationID)
	plan := "starter"
	if orgErr == nil && org != nil && org.Plan != "" {
		plan = org.Plan
	}
	existingWorkloads, listErr := h.store.ListWorkloads(r.Context(), env.OrganizationID, "")
	if listErr == nil {
		if quotaErr := licensing.CheckWorkloadQuota(plan, len(existingWorkloads)); quotaErr != nil {
			WriteError(w, r, http.StatusForbidden, "QUOTA_EXCEEDED", quotaErr.Error())
			return
		}
	}

	// Cryptographically validate SPIFFE ID against environment trust domain
	parsedSPIFFE, err := spiffe.ValidateAgainstTrustDomain(req.SPIFFEID, env.TrustDomain)
	if err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_SPIFFE_ID", "SPIFFE ID validation failed: "+err.Error())
		return
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	workloadID := hex.EncodeToString(rawID)

	workload := &models.Workload{
		ID:             workloadID,
		OrganizationID: env.OrganizationID,
		EnvironmentID:  req.EnvironmentID,
		Name:           req.Name,
		SPIFFEID:       parsedSPIFFE.Raw,
		Status:         "active",
	}

	if err := h.store.CreateWorkload(r.Context(), workload); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			WriteError(w, r, http.StatusConflict, "WORKLOAD_EXISTS", "Workload with this name already exists in environment")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to register workload")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: env.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "WORKLOAD_REGISTER",
		ResourceType:   "workload",
		ResourceID:     workload.ID,
		Payload: map[string]interface{}{
			"name":           workload.Name,
			"spiffe_id":      workload.SPIFFEID,
			"environment_id": workload.EnvironmentID,
		},
	})

	WriteJSON(w, http.StatusCreated, workload)
}

func (h *WorkloadHandler) ListWorkloads(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	envID := r.URL.Query().Get("environment_id")
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin && lookupOrgID == "" && envID != "" {
		if env, err := h.store.GetEnvironment(r.Context(), "", envID); err == nil {
			lookupOrgID = env.OrganizationID
		}
	}

	workloads, err := h.store.ListWorkloads(r.Context(), lookupOrgID, envID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list workloads")
		return
	}

	WriteJSON(w, http.StatusOK, workloads)
}

func (h *WorkloadHandler) GetWorkload(w http.ResponseWriter, r *http.Request, workloadID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	wld, err := h.store.GetWorkload(r.Context(), claims.OrganizationID, workloadID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Workload not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch workload")
		return
	}

	WriteJSON(w, http.StatusOK, wld)
}
