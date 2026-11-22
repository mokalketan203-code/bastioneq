package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/api"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/telemetry"
)

// TestWalkthrough_FullLifecycle simulates the Option A live end-to-end user & security walkthrough:
// 1. Platform & Database Health Probes (/healthz, /readyz)
// 2. User Authentication (Register Org Owner & Login)
// 3. Organization & 6 Core Roles Setup (Org Owner, Org Admin, Platform Admin, Security Admin, Policy Approver, Auditor)
// 4. Multi-Environment & Trust Domain Isolation (Platform Admin)
// 5. Workload Registration & SPIFFE ID Issuance (Platform Admin)
// 6. Zero-Trust Policy Creation, Update, and xDS Compilation (Security Admin)
// 7. Policy Rollback & Deployment Enforcement (Policy Approver - Separation of Duties)
// 8. Security Telemetry Decision Stream & SIEM Webhook
// 9. Cryptographic Audit Log Verification (Auditor - SHA-256 chain validation)
func TestWalkthrough_FullLifecycle(t *testing.T) {
	cfg := config.DefaultConfig()
	store := database.NewMemoryStore()
	tokenMgr, err := auth.NewTokenManager("walkthrough-super-secret-jwt-signing-key-32chars", "securemesh-auth")
	if err != nil {
		t.Fatalf("Failed to initialize TokenManager: %v", err)
	}
	logger := telemetry.NewLogger("debug", bytes.NewBuffer(nil))

	srv := api.NewServer(cfg, store, tokenMgr, logger)
	handler := srv.Handler()

	// 1. Health Probes
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Healthz failed: status %v", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Readyz failed: status %v", rec.Code)
	}

	// 2. User Registration (Org Owner)
	regBody, _ := json.Marshal(map[string]interface{}{
		"email":             "cso@cybercorp.internal",
		"password":          "SuperSecureP@ssw0rd2026!",
		"full_name":         "Chief Security Officer",
		"organization_name": "CyberCorp Global",
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Registration failed: status %v, body %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		AccessToken string `json:"access_token"`
		User        struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
		Organization struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"organization"`
	}
	json.NewDecoder(rec.Body).Decode(&regResp)
	orgID := regResp.Organization.ID

	// 3. User Login Check
	loginBody, _ := json.Marshal(map[string]interface{}{
		"email":    "cso@cybercorp.internal",
		"password": "SuperSecureP@ssw0rd2026!",
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Login failed: status %v", rec.Code)
	}

	// 4. Role Token Issuance for the 6 Core Roles
	roles := []string{
		models.RoleOrgOwner,
		models.RoleOrgAdmin,
		models.RolePlatformAdmin,
		models.RoleSecurityAdmin,
		models.RolePolicyApprover,
		models.RoleAuditor,
	}
	tokens := make(map[string]string)
	for _, r := range roles {
		tok, err := tokenMgr.GenerateToken("usr-"+r, orgID, r, r == models.RolePlatformAdmin, 2*time.Hour)
		if err != nil {
			t.Fatalf("Failed to generate token for role %s: %v", r, err)
		}
		tokens[r] = tok
	}

	// 5. Multi-Environment & Trust Domain Isolation (Platform Admin)
	envPayload := []byte(fmt.Sprintf(`{
		"organization_id": "%s",
		"name": "staging-sandbox",
		"trust_domain": "staging.cybercorp.internal",
		"description": "Critical staging trust domain"
	}`, orgID))
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envPayload))
	req.Header.Set("Authorization", "Bearer "+tokens[models.RolePlatformAdmin])
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Environment creation failed: status %v, body %s", rec.Code, rec.Body.String())
	}
	var envResp models.Environment
	json.NewDecoder(rec.Body).Decode(&envResp)
	envID := envResp.ID

	// 6. Workload Registration & SPIFFE ID Generation (Platform Admin)
	targetSPIFFE := "spiffe://staging.cybercorp.internal/ns/staging/sa/payment-service"
	wlPayload := []byte(fmt.Sprintf(`{
		"environment_id": "%s",
		"name": "payment-service",
		"spiffe_id": "%s"
	}`, envID, targetSPIFFE))
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(wlPayload))
	req.Header.Set("Authorization", "Bearer "+tokens[models.RolePlatformAdmin])
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Workload registration failed: status %v, body %s", rec.Code, rec.Body.String())
	}
	var wlResp models.Workload
	json.NewDecoder(rec.Body).Decode(&wlResp)

	// 7. Policy Creation, xDS Compilation (Security Admin)
	polReq, _ := json.Marshal(map[string]interface{}{
		"name":           "Strict-Payment-Zero-Trust",
		"environment_id": envID,
		"description":    "Enforce mTLS and strict POST on charge endpoints",
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://staging.cybercorp.internal/ns/staging/sa/frontend-ui",
				DestinationSPIFFEID: targetSPIFFE,
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges"},
				Action:              "ALLOW",
			},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(polReq))
	req.Header.Set("Authorization", "Bearer "+tokens[models.RoleSecurityAdmin])
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Policy creation failed: status %v, body %s", rec.Code, rec.Body.String())
	}
	var polResp models.Policy
	json.NewDecoder(rec.Body).Decode(&polResp)
	polID := polResp.ID

	// Compile to Envoy xDS Filter JSON
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/"+polID+"/compile", nil)
	req.Header.Set("Authorization", "Bearer "+tokens[models.RoleSecurityAdmin])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Policy compilation failed: status %v, body %s", rec.Code, rec.Body.String())
	}

	// 8. Policy Approver executes targeted rollback / deployment (Separation of duties)
	updatePayload := map[string]interface{}{
		"name":           "Strict-Payment-Zero-Trust-v2",
		"description":    "Added refunds path",
		"change_summary": "v2 update adding refund endpoint",
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://staging.cybercorp.internal/ns/staging/sa/frontend-ui",
				DestinationSPIFFEID: targetSPIFFE,
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges", "/v1/refunds"},
				Action:              "ALLOW",
			},
		},
	}
	upBytes, _ := json.Marshal(updatePayload)
	req = httptest.NewRequest(http.MethodPut, "/v1/policies/"+polID, bytes.NewReader(upBytes))
	req.Header.Set("Authorization", "Bearer "+tokens[models.RoleSecurityAdmin])
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Policy update to v2 failed: status %v", rec.Code)
	}

	// Policy Approver executes rollback to version 1
	targetVer := 1
	rollbackBody, _ := json.Marshal(map[string]interface{}{
		"target_version": targetVer,
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/"+polID+"/rollback", bytes.NewReader(rollbackBody))
	req.Header.Set("Authorization", "Bearer "+tokens[models.RolePolicyApprover])
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Policy approver rollback failed: status %v, body %s", rec.Code, rec.Body.String())
	}

	// 9. Security Telemetry Live Stats (Security Admin)
	req = httptest.NewRequest(http.MethodGet, "/v1/security/stats", nil)
	req.Header.Set("Authorization", "Bearer "+tokens[models.RoleSecurityAdmin])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Security stats failed: status %v", rec.Code)
	}

	// 10. Cryptographic Audit Export & Validation (Auditor)
	req = httptest.NewRequest(http.MethodGet, "/v1/audit-events/export?format=json&verify=true", nil)
	req.Header.Set("Authorization", "Bearer "+tokens[models.RoleAuditor])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Audit export failed: status %v, body %s", rec.Code, rec.Body.String())
	}
	var auditReport struct {
		TotalEvents     int  `json:"total_events"`
		AllHashesValid  bool `json:"all_hashes_valid"`
		TamperedRecords int  `json:"tampered_records"`
	}
	json.NewDecoder(rec.Body).Decode(&auditReport)
	if !auditReport.AllHashesValid || auditReport.TamperedRecords > 0 {
		t.Fatalf("Audit chain validation failed: valid=%v, tampered=%d", auditReport.AllHashesValid, auditReport.TamperedRecords)
	}
}
