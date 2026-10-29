package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/envoy"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/policy"
)

type PolicyHandler struct {
	store      database.Store
	validator  *policy.Validator
	simulator  *policy.Simulator
	translator *envoy.Translator
}

func NewPolicyHandler(store database.Store) *PolicyHandler {
	return &PolicyHandler{
		store:      store,
		validator:  policy.NewValidator(),
		simulator:  policy.NewSimulator(),
		translator: envoy.NewTranslator(),
	}
}

type CreatePolicyRequest struct {
	EnvironmentID string              `json:"environment_id"`
	Name          string              `json:"name"`
	Description   string              `json:"description,omitempty"`
	Rules         []models.PolicyRule `json:"rules"`
}

func (h *PolicyHandler) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req CreatePolicyRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.EnvironmentID == "" || req.Name == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "environment_id and name are required")
		return
	}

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

	// Validate policy rules syntax and conflicts
	valRes := h.validator.Validate(req.Rules, env.TrustDomain)
	if !valRes.Valid {
		WriteJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error_code": "POLICY_VALIDATION_FAILED",
			"message":    "Policy rules contain syntax errors, conflicts, or trust domain violations",
			"details":    valRes.Errors,
			"conflicts":  valRes.Conflicts,
		})
		return
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	policyID := hex.EncodeToString(rawID)

	pol := &models.Policy{
		ID:             policyID,
		OrganizationID: env.OrganizationID,
		EnvironmentID:  req.EnvironmentID,
		Name:           req.Name,
		Description:    req.Description,
		Status:         "draft",
		CurrentVersion: 1,
		Rules:          req.Rules,
	}

	if err := h.store.CreatePolicy(r.Context(), pol); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to persist policy: "+err.Error())
		return
	}

	// Record initial version 1
	b, _ := json.Marshal(pol.Rules)
	hSum := sha256.Sum256(b)
	hashStr := hex.EncodeToString(hSum[:])

	_ = h.store.CreatePolicyVersion(r.Context(), &models.PolicyVersion{
		ID:            hex.EncodeToString(rawID) + "-v1",
		PolicyID:      pol.ID,
		Version:       1,
		Rules:         pol.Rules,
		CompiledHash:  hashStr,
		CreatedBy:     claims.UserID,
		ChangeSummary: "Initial policy draft",
	})

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: env.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "POLICY_CREATE",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		Payload: map[string]interface{}{
			"name":           pol.Name,
			"environment_id": pol.EnvironmentID,
			"rules_count":    len(pol.Rules),
		},
	})

	WriteJSON(w, http.StatusCreated, pol)
}

func (h *PolicyHandler) ListPolicies(w http.ResponseWriter, r *http.Request) {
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
	policies, err := h.store.ListPolicies(r.Context(), lookupOrgID, envID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list policies")
		return
	}

	WriteJSON(w, http.StatusOK, policies)
}

func (h *PolicyHandler) GetPolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	pol, err := h.store.GetPolicy(r.Context(), lookupOrgID, policyID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve policy")
		return
	}

	WriteJSON(w, http.StatusOK, pol)
}

func (h *PolicyHandler) ValidatePolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	pol, err := h.store.GetPolicy(r.Context(), lookupOrgID, policyID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
		return
	}

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, pol.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to find environment")
		return
	}

	res := h.validator.Validate(pol.Rules, env.TrustDomain)
	WriteJSON(w, http.StatusOK, res)
}

func (h *PolicyHandler) SimulatePolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	pol, err := h.store.GetPolicy(r.Context(), lookupOrgID, policyID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
		return
	}

	var req policy.SimulationRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_BODY", "Invalid simulation request payload")
		return
	}

	outcome := h.simulator.Evaluate(pol.Rules, req)
	WriteJSON(w, http.StatusOK, outcome)
}

func (h *PolicyHandler) DeployPolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	pol, err := h.store.GetPolicy(r.Context(), lookupOrgID, policyID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
		return
	}

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, pol.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to find environment")
		return
	}

	// 1. Compile to Envoy dynamic xDS configuration bundle
	versionStr := fmt.Sprintf("v%d", pol.CurrentVersion)
	bundle, err := h.translator.Compile(pol.OrganizationID, pol.EnvironmentID, versionStr, env.TrustDomain, pol.Rules)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "COMPILATION_ERROR", "Envoy compilation failed: "+err.Error())
		return
	}

	// 2. Mark policy as deployed
	pol.Status = "deployed"
	_ = h.store.UpdatePolicy(r.Context(), pol)

	// 3. Record deployment
	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	deployID := hex.EncodeToString(rawID)

	deployment := &models.PolicyDeployment{
		ID:             deployID,
		OrganizationID: pol.OrganizationID,
		PolicyID:       pol.ID,
		PolicyVersion:  pol.CurrentVersion,
		Status:         "successful",
		DeployedBy:     claims.UserID,
	}
	_ = h.store.CreatePolicyDeployment(r.Context(), deployment)

	// 4. Record audit event
	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: pol.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "POLICY_DEPLOY",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		Payload: map[string]interface{}{
			"version":     pol.CurrentVersion,
			"config_hash": bundle.ConfigHash,
		},
	})

	WriteJSON(w, http.StatusAccepted, map[string]interface{}{
		"status":        "deployed",
		"deployment_id": deployment.ID,
		"version":       pol.CurrentVersion,
		"config_hash":   bundle.ConfigHash,
		"envoy_bundle":  bundle,
	})
}

func (h *PolicyHandler) RollbackPolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}
	pol, err := h.store.GetPolicy(r.Context(), lookupOrgID, policyID)
	if err != nil {
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
		return
	}

	versions, err := h.store.ListPolicyVersions(r.Context(), pol.ID)
	if err != nil || len(versions) < 2 {
		WriteError(w, r, http.StatusBadRequest, "NO_ROLLBACK_AVAILABLE", "No prior policy versions exist to roll back to")
		return
	}

	// Pick previous version
	prevVersion := versions[len(versions)-2]

	pol.Rules = prevVersion.Rules
	pol.CurrentVersion = prevVersion.Version
	pol.Status = "rolled_back"
	_ = h.store.UpdatePolicy(r.Context(), pol)

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: pol.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "POLICY_ROLLBACK",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		Payload: map[string]interface{}{
			"rolled_back_to_version": prevVersion.Version,
		},
	})

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":                 "rolled_back",
		"rolled_back_to_version": prevVersion.Version,
		"rules_count":            len(pol.Rules),
	})
}
