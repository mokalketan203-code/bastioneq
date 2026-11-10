package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/securemesh/securemesh/internal/agent"
	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/envoy"
	"github.com/securemesh/securemesh/internal/models"
)

// AgentHandler processes requests from workload node agents.
type AgentHandler struct {
	store      database.Store
	translator *envoy.Translator
}

// NewAgentHandler constructs an AgentHandler.
func NewAgentHandler(store database.Store) *AgentHandler {
	return &AgentHandler{
		store:      store,
		translator: envoy.NewTranslator(),
	}
}

// Heartbeat processes periodic heartbeat pings from workload agents.
func (h *AgentHandler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var payload agent.HeartbeatPayload
	if err := ReadJSON(r, &payload); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_BODY", "Invalid heartbeat payload")
		return
	}

	payload.WorkloadID = strings.TrimSpace(payload.WorkloadID)
	if payload.WorkloadID == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "workload_id is required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}

	wld, err := h.store.GetWorkload(r.Context(), lookupOrgID, payload.WorkloadID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Workload not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve workload")
		return
	}

	now := time.Now().UTC()
	if !payload.Timestamp.IsZero() {
		now = payload.Timestamp
	}
	wld.LastHeartbeat = &now
	wld.Status = "active"
	if payload.ActiveConfigVersion != "" {
		wld.ActiveConfigVersion = payload.ActiveConfigVersion
	}

	if err := h.store.UpdateWorkload(r.Context(), wld); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update workload heartbeat")
		return
	}

	// Look up deployed policies in workload's environment to report latest policy version
	activeVer := wld.ActiveConfigVersion
	if activeVer == "" {
		activeVer = "v1.0"
	}
	policyVer := 1

	policies, err := h.store.ListPolicies(r.Context(), wld.OrganizationID, wld.EnvironmentID)
	if err == nil {
		for _, p := range policies {
			if p.Status == "deployed" && p.CurrentVersion >= policyVer {
				policyVer = p.CurrentVersion
				activeVer = fmt.Sprintf("v%d.0", p.CurrentVersion)
			}
		}
	}

	resp := agent.HeartbeatResponse{
		Status:              "ok",
		ActiveConfigVersion: activeVer,
		PolicyVersion:       policyVer,
	}

	WriteJSON(w, http.StatusOK, resp)
}

// GetConfig delivers dynamic Envoy xDS configuration snapshot to the requesting agent.
func (h *AgentHandler) GetConfig(w http.ResponseWriter, r *http.Request, workloadID string) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	workloadID = strings.TrimSpace(workloadID)
	if workloadID == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "workload_id is required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		lookupOrgID = ""
	}

	wld, err := h.store.GetWorkload(r.Context(), lookupOrgID, workloadID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) || errors.Is(err, database.ErrAccessDenied) {
			WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Workload not found")
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve workload")
		return
	}

	env, err := h.store.GetEnvironment(r.Context(), lookupOrgID, wld.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve environment")
		return
	}

	// Retrieve deployed policies in environment
	policies, err := h.store.ListPolicies(r.Context(), wld.OrganizationID, wld.EnvironmentID)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve policies")
		return
	}

	var activeRules []models.PolicyRule
	highestVersion := 1
	for _, p := range policies {
		if p.Status == "deployed" {
			activeRules = append(activeRules, p.Rules...)
			if p.CurrentVersion > highestVersion {
				highestVersion = p.CurrentVersion
			}
		}
	}

	versionStr := fmt.Sprintf("v%d.0", highestVersion)
	bundle, err := h.translator.Compile(wld.OrganizationID, wld.EnvironmentID, versionStr, env.TrustDomain, activeRules)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "COMPILATION_ERROR", "Failed to compile Envoy configuration: "+err.Error())
		return
	}

	bundleJSON, _ := json.Marshal(bundle)

	bootstrapYAML := fmt.Sprintf(`# SecureMesh Envoy Bootstrap Configuration
# Workload: %s (%s)
# Config Version: %s
# Hash: %s
admin:
  access_log:
  - name: envoy.access_loggers.stdout
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 15000
static_resources:
  listeners: []
  clusters: []
`, wld.Name, wld.SPIFFEID, versionStr, bundle.ConfigHash)

	resp := agent.EnvoyConfigResponse{
		WorkloadID:    wld.ID,
		ConfigVersion: versionStr,
		BootstrapYAML: bootstrapYAML,
		XDS:           bundleJSON,
	}

	WriteJSON(w, http.StatusOK, resp)
}
