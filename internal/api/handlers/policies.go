package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/envoy"
	"github.com/securemesh/securemesh/internal/licensing"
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

	// Enforce organization policy quota
	org, orgErr := h.store.GetOrganization(r.Context(), env.OrganizationID)
	plan := "starter"
	if orgErr == nil && org != nil && org.Plan != "" {
		plan = org.Plan
	}
	existingPolicies, listErr := h.store.ListPolicies(r.Context(), env.OrganizationID, "")
	if listErr == nil {
		if quotaErr := licensing.CheckPolicyQuota(plan, len(existingPolicies)); quotaErr != nil {
			WriteError(w, r, http.StatusForbidden, "QUOTA_EXCEEDED", quotaErr.Error())
			return
		}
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

	// Record initial version 1 with Envoy dynamic compilation
	versionStr := fmt.Sprintf("v%d", pol.CurrentVersion)
	bundle, _ := h.translator.Compile(pol.OrganizationID, pol.EnvironmentID, versionStr, env.TrustDomain, pol.Rules)
	var compiledHash string
	var compiledXDS json.RawMessage
	if bundle != nil {
		compiledHash = bundle.ConfigHash
		if b, err := json.Marshal(bundle); err == nil {
			compiledXDS = b
		}
	} else {
		b, _ := json.Marshal(pol.Rules)
		hSum := sha256.Sum256(b)
		compiledHash = hex.EncodeToString(hSum[:])
	}

	_ = h.store.CreatePolicyVersion(r.Context(), &models.PolicyVersion{
		ID:            hex.EncodeToString(rawID) + "-v1",
		PolicyID:      pol.ID,
		Version:       1,
		Rules:         pol.Rules,
		CompiledHash:  compiledHash,
		CompiledXDS:   compiledXDS,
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
			"compiled_hash":  compiledHash,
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

type UpdatePolicyRequest struct {
	Name          string              `json:"name,omitempty"`
	Description   string              `json:"description,omitempty"`
	Rules         []models.PolicyRule `json:"rules"`
	ChangeSummary string              `json:"change_summary,omitempty"`
}

func (h *PolicyHandler) UpdatePolicy(w http.ResponseWriter, r *http.Request, policyID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var req UpdatePolicyRequest
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed or unparseable JSON body")
		return
	}

	if len(req.Rules) == 0 {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "At least one policy rule is required")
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

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, pol.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	// Validate updated rules
	valRes := h.validator.Validate(req.Rules, env.TrustDomain)
	if !valRes.Valid {
		WriteJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error_code": "POLICY_VALIDATION_FAILED",
			"message":    "Updated policy rules contain syntax errors, conflicts, or trust domain violations",
			"details":    valRes.Errors,
			"conflicts":  valRes.Conflicts,
		})
		return
	}

	// Increment version
	pol.CurrentVersion++
	if strings.TrimSpace(req.Name) != "" {
		pol.Name = strings.TrimSpace(req.Name)
	}
	if req.Description != "" {
		pol.Description = req.Description
	}
	pol.Rules = req.Rules
	pol.Status = "draft" // Moving back to draft until re-deployed

	// Dynamic Envoy xDS compilation
	versionStr := fmt.Sprintf("v%d", pol.CurrentVersion)
	bundle, _ := h.translator.Compile(pol.OrganizationID, pol.EnvironmentID, versionStr, env.TrustDomain, pol.Rules)
	var compiledHash string
	var compiledXDS json.RawMessage
	if bundle != nil {
		compiledHash = bundle.ConfigHash
		if b, err := json.Marshal(bundle); err == nil {
			compiledXDS = b
		}
	} else {
		b, _ := json.Marshal(pol.Rules)
		hSum := sha256.Sum256(b)
		compiledHash = hex.EncodeToString(hSum[:])
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	versionID := hex.EncodeToString(rawID)

	changeSummary := strings.TrimSpace(req.ChangeSummary)
	if changeSummary == "" {
		changeSummary = fmt.Sprintf("Updated policy to version %d", pol.CurrentVersion)
	}

	pv := &models.PolicyVersion{
		ID:            versionID,
		PolicyID:      pol.ID,
		Version:       pol.CurrentVersion,
		Rules:         pol.Rules,
		CompiledHash:  compiledHash,
		CompiledXDS:   compiledXDS,
		CreatedBy:     claims.UserID,
		ChangeSummary: changeSummary,
	}

	if err := h.store.CreatePolicyVersion(r.Context(), pv); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to record policy version: "+err.Error())
		return
	}

	if err := h.store.UpdatePolicy(r.Context(), pol); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update policy: "+err.Error())
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: pol.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "POLICY_UPDATE",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		Payload: map[string]interface{}{
			"version":        pol.CurrentVersion,
			"rules_count":    len(pol.Rules),
			"compiled_hash":  compiledHash,
			"change_summary": changeSummary,
		},
	})

	WriteJSON(w, http.StatusOK, pol)
}

func (h *PolicyHandler) CompilePolicy(w http.ResponseWriter, r *http.Request, policyID string) {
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

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, pol.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	versionStr := fmt.Sprintf("v%d", pol.CurrentVersion)
	bundle, err := h.translator.Compile(pol.OrganizationID, pol.EnvironmentID, versionStr, env.TrustDomain, pol.Rules)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "COMPILATION_ERROR", "Envoy xDS compilation failed: "+err.Error())
		return
	}

	WriteJSON(w, http.StatusOK, bundle)
}

func (h *PolicyHandler) ListPolicyVersions(w http.ResponseWriter, r *http.Request, policyID string) {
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

	versions, err := h.store.ListPolicyVersions(r.Context(), pol.ID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list policy versions")
		return
	}

	sort.Slice(versions, func(i, j int) bool {
		return versions[i].Version < versions[j].Version
	})

	WriteJSON(w, http.StatusOK, versions)
}

func (h *PolicyHandler) GetPolicyVersion(w http.ResponseWriter, r *http.Request, policyID string, versionNum int) {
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

	versions, err := h.store.ListPolicyVersions(r.Context(), pol.ID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list policy versions")
		return
	}

	for _, v := range versions {
		if v.Version == versionNum {
			WriteJSON(w, http.StatusOK, v)
			return
		}
	}

	WriteError(w, r, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Policy version %d not found", versionNum))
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

type RollbackPolicyRequest struct {
	TargetVersion *int `json:"target_version,omitempty"`
}

func (h *PolicyHandler) RollbackPolicy(w http.ResponseWriter, r *http.Request, policyID string) {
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
		WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy not found")
		return
	}

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, pol.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	var req RollbackPolicyRequest
	if r.Body != nil && r.ContentLength > 0 {
		if err := ReadJSON(r, &req); err != nil {
			WriteError(w, r, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Malformed rollback request payload")
			return
		}
	}

	versions, err := h.store.ListPolicyVersions(r.Context(), pol.ID)
	if err != nil || len(versions) < 2 {
		WriteError(w, r, http.StatusBadRequest, "NO_ROLLBACK_AVAILABLE", "No prior policy versions exist to roll back to")
		return
	}

	// Sort versions in ascending order
	sort.Slice(versions, func(i, j int) bool {
		return versions[i].Version < versions[j].Version
	})

	var target *models.PolicyVersion
	if req.TargetVersion != nil {
		targetNum := *req.TargetVersion
		if targetNum == pol.CurrentVersion {
			WriteError(w, r, http.StatusBadRequest, "INVALID_TARGET_VERSION", fmt.Sprintf("Version %d is already the current active version", targetNum))
			return
		}
		for _, v := range versions {
			if v.Version == targetNum {
				target = v
				break
			}
		}
		if target == nil {
			WriteError(w, r, http.StatusBadRequest, "INVALID_TARGET_VERSION", fmt.Sprintf("Target version %d does not exist for policy", targetNum))
			return
		}
	} else {
		// Pick the immediate previous version before currentVersion
		for i := len(versions) - 1; i >= 0; i-- {
			if versions[i].Version < pol.CurrentVersion {
				target = versions[i]
				break
			}
		}
		if target == nil {
			target = versions[len(versions)-2]
		}
	}

	// Dynamic Envoy xDS compilation for rolled back rules
	versionStr := fmt.Sprintf("v%d-rollback", target.Version)
	bundle, err := h.translator.Compile(pol.OrganizationID, pol.EnvironmentID, versionStr, env.TrustDomain, target.Rules)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "COMPILATION_ERROR", "Envoy compilation failed during rollback: "+err.Error())
		return
	}

	// Roll back policy
	pol.Rules = target.Rules
	pol.CurrentVersion = target.Version
	pol.Status = "rolled_back"
	if err := h.store.UpdatePolicy(r.Context(), pol); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update policy: "+err.Error())
		return
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	deployID := hex.EncodeToString(rawID)

	deployment := &models.PolicyDeployment{
		ID:              deployID,
		OrganizationID:  pol.OrganizationID,
		PolicyID:        pol.ID,
		PolicyVersion:   target.Version,
		Status:          "successful",
		DeployedBy:      claims.UserID,
		RollbackVersion: &target.Version,
	}
	_ = h.store.CreatePolicyDeployment(r.Context(), deployment)

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: pol.OrganizationID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "POLICY_ROLLBACK",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		Payload: map[string]interface{}{
			"rolled_back_to_version": target.Version,
			"deployment_id":          deployment.ID,
			"config_hash":            bundle.ConfigHash,
			"rules_count":            len(pol.Rules),
		},
	})

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":                 "rolled_back",
		"rolled_back_to_version": target.Version,
		"deployment_id":          deployment.ID,
		"config_hash":            bundle.ConfigHash,
		"rules_count":            len(pol.Rules),
		"envoy_bundle":           bundle,
	})
}
