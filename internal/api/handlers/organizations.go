package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type OrganizationHandler struct {
	store database.Store
}

func NewOrganizationHandler(store database.Store) *OrganizationHandler {
	return &OrganizationHandler{store: store}
}

type CreateOrgRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
	Plan string `json:"plan,omitempty"`
}

func (h *OrganizationHandler) CreateOrganization(w http.ResponseWriter, r *http.Request) {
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

	claims := middleware.GetClaims(r.Context())
	actorID := "anonymous"
	actorRole := "none"
	if claims != nil {
		actorID = claims.UserID
		actorRole = claims.Role
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: org.ID,
		ActorID:        actorID,
		ActorRole:      actorRole,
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
