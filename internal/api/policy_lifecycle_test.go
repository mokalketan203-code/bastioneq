package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/models"
)

func TestPolicy_Lifecycle_UpdateAndVersioning(t *testing.T) {
	server, _, tm := setupTestServer(t)

	token, err := tm.GenerateToken("usr-owner", "org-acme-1", models.RoleOrgOwner, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	policyID := "pol-orders-to-payments-1"

	// 1. Initial policy is seeded with version 1
	// Verify initial versions list
	req := httptest.NewRequest(http.MethodGet, "/v1/policies/"+policyID+"/versions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from GET /v1/policies/%s/versions, got %d: %s", policyID, rec.Code, rec.Body.String())
	}

	var versions []*models.PolicyVersion
	if err := json.Unmarshal(rec.Body.Bytes(), &versions); err != nil {
		t.Fatalf("Failed to decode policy versions: %v", err)
	}
	if len(versions) != 1 {
		t.Fatalf("Expected 1 initial version, got %d", len(versions))
	}
	if versions[0].Version != 1 {
		t.Fatalf("Expected version 1, got %d", versions[0].Version)
	}

	// 2. Update policy rules -> increments to version 2
	updatePayload := map[string]interface{}{
		"name":        "orders-to-payments-updated",
		"description": "Updated rule set adding refund processing",
		"change_summary": "Added /v1/refund-status endpoint rule",
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST", "GET"},
				Paths:               []string{"/v1/charges", "/v1/refunds", "/v1/refund-status"},
				Action:              "ALLOW",
			},
		},
	}
	b, _ := json.Marshal(updatePayload)
	req = httptest.NewRequest(http.MethodPut, "/v1/policies/pol-orders-to-payments-1", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from PUT /v1/policies/pol-orders-to-payments-1, got %d: %s", rec.Code, rec.Body.String())
	}

	var updatedPol models.Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedPol); err != nil {
		t.Fatalf("Failed to decode updated policy: %v", err)
	}
	if updatedPol.CurrentVersion != 2 {
		t.Fatalf("Expected CurrentVersion == 2, got %d", updatedPol.CurrentVersion)
	}
	if len(updatedPol.Rules[0].Paths) != 3 {
		t.Fatalf("Expected 3 paths in updated rule, got %d", len(updatedPol.Rules[0].Paths))
	}

	// 3. Verify ListPolicyVersions now contains v1 and v2
	req = httptest.NewRequest(http.MethodGet, "/v1/policies/pol-orders-to-payments-1/versions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d", rec.Code)
	}
	var allVersions []*models.PolicyVersion
	if err := json.Unmarshal(rec.Body.Bytes(), &allVersions); err != nil {
		t.Fatalf("Failed to decode versions: %v", err)
	}
	if len(allVersions) != 2 {
		t.Fatalf("Expected 2 versions, got %d", len(allVersions))
	}
	if allVersions[1].Version != 2 || allVersions[1].ChangeSummary != "Added /v1/refund-status endpoint rule" {
		t.Errorf("Unexpected version 2 details: %+v", allVersions[1])
	}

	// 4. Verify GetPolicyVersion individual retrieval for v1 and v2
	req = httptest.NewRequest(http.MethodGet, "/v1/policies/pol-orders-to-payments-1/versions/1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for version 1, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/policies/pol-orders-to-payments-1/versions/2", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for version 2, got %d", rec.Code)
	}

	// Non-existent version returns 404
	req = httptest.NewRequest(http.MethodGet, "/v1/policies/pol-orders-to-payments-1/versions/99", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Expected 404 for non-existent version, got %d", rec.Code)
	}
}

func TestPolicy_EnvoyXDSCompilation(t *testing.T) {
	server, _, tm := setupTestServer(t)

	token, err := tm.GenerateToken("usr-owner", "org-acme-1", models.RoleOrgOwner, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/compile", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/policies/pol-orders-to-payments-1/compile, got %d: %s", rec.Code, rec.Body.String())
	}

	var bundle map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("Failed to parse compiled bundle: %v", err)
	}

	if bundle["version"] == nil || bundle["config_hash"] == nil {
		t.Fatalf("Expected version and config_hash in Envoy bundle: %+v", bundle)
	}

	rbacRaw, ok := bundle["envoy_rbac"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected envoy_rbac map in bundle: %+v", bundle)
	}

	if rbacRaw["@type"] != "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC" {
		t.Errorf("Expected Envoy RBAC v3 type URL, got %v", rbacRaw["@type"])
	}

	tlsRaw, ok := bundle["tls_context"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected tls_context in bundle: %+v", bundle)
	}
	if tlsRaw["require_client_certificate"] != true {
		t.Errorf("Expected require_client_certificate == true in mTLS validation context")
	}
}

func TestPolicy_Rollback_SpecificTargetVersion(t *testing.T) {
	server, _, tm := setupTestServer(t)

	ownerToken, _ := tm.GenerateToken("usr-owner", "org-acme-1", models.RoleOrgOwner, false, time.Hour)

	// Step 1: Update policy to v2
	v2Payload := map[string]interface{}{
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges"},
				Action:              "ALLOW",
			},
		},
		"change_summary": "v2 restricted paths",
	}
	b2, _ := json.Marshal(v2Payload)
	req := httptest.NewRequest(http.MethodPut, "/v1/policies/pol-orders-to-payments-1", bytes.NewReader(b2))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Failed to update policy to v2: %d", rec.Code)
	}

	// Step 2: Update policy to v3
	v3Payload := map[string]interface{}{
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"GET"},
				Paths:               []string{"/v1/metrics"},
				Action:              "ALLOW",
			},
		},
		"change_summary": "v3 metrics only",
	}
	b3, _ := json.Marshal(v3Payload)
	req = httptest.NewRequest(http.MethodPut, "/v1/policies/pol-orders-to-payments-1", bytes.NewReader(b3))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Failed to update policy to v3: %d", rec.Code)
	}

	// Step 3: Rollback directly to Version 1 using targeted rollback payload
	targetVer := 1
	rbPayload := map[string]interface{}{
		"target_version": targetVer,
	}
	rbBytes, _ := json.Marshal(rbPayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/rollback", bytes.NewReader(rbBytes))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from rollback to v1, got %d: %s", rec.Code, rec.Body.String())
	}

	var rbResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rbResp); err != nil {
		t.Fatalf("Failed to decode rollback response: %v", err)
	}
	if rbResp["status"] != "rolled_back" {
		t.Errorf("Expected status 'rolled_back', got %v", rbResp["status"])
	}
	if float64(targetVer) != rbResp["rolled_back_to_version"] {
		t.Errorf("Expected rolled_back_to_version %d, got %v", targetVer, rbResp["rolled_back_to_version"])
	}

	// Verify policy state is restored to v1
	req = httptest.NewRequest(http.MethodGet, "/v1/policies/pol-orders-to-payments-1", nil)
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	var activePol models.Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &activePol)
	if activePol.CurrentVersion != 1 {
		t.Errorf("Expected current_version 1 after rollback, got %d", activePol.CurrentVersion)
	}
	if activePol.Status != "rolled_back" {
		t.Errorf("Expected status 'rolled_back', got %s", activePol.Status)
	}
	// Initial v1 had paths /v1/charges and /v1/refunds
	if len(activePol.Rules[0].Paths) != 2 {
		t.Errorf("Expected 2 paths from v1 rules, got %d", len(activePol.Rules[0].Paths))
	}
}

func TestPolicy_Rollback_InvalidTargetRejection(t *testing.T) {
	server, _, tm := setupTestServer(t)

	ownerToken, _ := tm.GenerateToken("usr-owner", "org-acme-1", models.RoleOrgOwner, false, time.Hour)

	// Step 1: Update to v2 so there are 2 versions available
	v2Payload := map[string]interface{}{
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges"},
				Action:              "ALLOW",
			},
		},
	}
	b2, _ := json.Marshal(v2Payload)
	req := httptest.NewRequest(http.MethodPut, "/v1/policies/pol-orders-to-payments-1", bytes.NewReader(b2))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	// 1. Rollback to non-existent version 99 -> 400 Bad Request
	badTarget := 99
	rbPayload := map[string]interface{}{"target_version": badTarget}
	b, _ := json.Marshal(rbPayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/rollback", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for non-existent target version 99, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Rollback to currently active version 2 -> 400 Bad Request
	activeTarget := 2
	rbPayload = map[string]interface{}{"target_version": activeTarget}
	b, _ = json.Marshal(rbPayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/rollback", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for rolling back to active version 2, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPolicy_Rollback_RBAC_SeparationOfDuties(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// Security Admin can write policy (create/update) but CANNOT deploy or rollback
	secAdminToken, err := tm.GenerateToken("usr-secadmin", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// Policy Approver CAN deploy and rollback, but cannot write policy
	approverToken, err := tm.GenerateToken("usr-approver", "org-acme-1", models.RolePolicyApprover, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Security Admin updates policy to create version 2 (Authorized: PermPolicyWrite)
	updatePayload := map[string]interface{}{
		"rules": []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges"},
				Action:              "ALLOW",
			},
		},
		"change_summary": "v2 security update",
	}
	b, _ := json.Marshal(updatePayload)
	req := httptest.NewRequest(http.MethodPut, "/v1/policies/pol-orders-to-payments-1", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Security admin should be allowed to update policy rules (PermPolicyWrite), got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Security Admin attempts deployment -> Forbidden 403 (Four-Eyes principle)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/deployments", nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Security admin must be FORBIDDEN from deploying policy (Four-Eyes), got %d", rec.Code)
	}

	// 3. Security Admin attempts rollback -> Forbidden 403 (Four-Eyes principle)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/rollback", nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Security admin must be FORBIDDEN from rolling back policy (Four-Eyes), got %d", rec.Code)
	}

	// 4. Policy Approver attempts rollback -> Authorized 200 (PermPolicyDeploy)
	rbPayload := map[string]interface{}{"target_version": 1}
	rbBytes, _ := json.Marshal(rbPayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/pol-orders-to-payments-1/rollback", bytes.NewReader(rbBytes))
	req.Header.Set("Authorization", "Bearer "+approverToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Policy approver must be ALLOWED to rollback policy, got %d: %s", rec.Code, rec.Body.String())
	}
}
