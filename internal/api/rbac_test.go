package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/models"
)

func TestRBAC_ListRoles(t *testing.T) {
	server, _, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/roles", nil)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/auth/roles, got %d", rec.Code)
	}

	var roles []auth.RoleDefinition
	if err := json.Unmarshal(rec.Body.Bytes(), &roles); err != nil {
		t.Fatalf("Failed to parse roles catalog: %v", err)
	}

	if len(roles) < 8 {
		t.Fatalf("Expected at least 8 predefined RBAC roles, got %d", len(roles))
	}

	roleMap := make(map[string]auth.RoleDefinition)
	for _, r := range roles {
		roleMap[r.ID] = r
	}

	// Verify key separation-of-duties roles are registered
	requiredRoles := []string{
		models.RolePlatformAdmin,
		models.RoleOrgOwner,
		models.RoleOrgAdmin,
		models.RoleSecurityAdmin,
		models.RolePolicyApprover,
		models.RoleAuditor,
		models.RoleSupportOperator,
		models.RoleBillingAdmin,
		models.RoleAutomationClient,
	}

	for _, reqRole := range requiredRoles {
		if _, ok := roleMap[reqRole]; !ok {
			t.Errorf("Expected role '%s' in role catalog", reqRole)
		}
	}
}

func TestRBAC_SeparationOfDuties_SecurityAdmin(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"
	envID := "env-prod-1"

	// Issue token with RoleSecurityAdmin
	secAdminToken, err := tm.GenerateToken("usr-sec-1", orgID, models.RoleSecurityAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Security Admin CAN register workloads (PermWorkloadWrite)
	wldPayload := []byte(fmt.Sprintf(`{
		"environment_id": "%s",
		"name": "cart-service",
		"spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/cart-service"
	}`, envID))
	req := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(wldPayload))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Security Admin should be able to create workload, got status %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 2. Security Admin CAN author policies (PermPolicyWrite)
	polPayload := []byte(fmt.Sprintf(`{
		"environment_id": "%s",
		"name": "cart-to-payment",
		"description": "Rules for cart service to payment gateway",
		"rules": [
			{
				"source_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/cart-service",
				"destination_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				"protocol": "http",
				"methods": ["POST"],
				"paths": ["/v1/charge"],
				"action": "ALLOW"
			}
		]
	}`, envID))
	req = httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(polPayload))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Security Admin should be able to author policy, got status %d (body: %s)", rec.Code, rec.Body.String())
	}

	var createdPol models.Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &createdPol); err != nil {
		t.Fatalf("Failed to parse created policy: %v", err)
	}

	// 3. Security Admin CAN simulate policies (PermPolicyRead)
	simPayload := []byte(`{
		"source_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/cart-service",
		"destination_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		"protocol": "http",
		"method": "POST",
		"path": "/v1/charge"
	}`)
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/policies/%s/simulate", createdPol.ID), bytes.NewReader(simPayload))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Security Admin should be able to simulate policy, got status %d", rec.Code)
	}

	// 4. SEPARATION OF DUTIES: Security Admin CANNOT deploy policies (PermPolicyDeploy is denied)
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/policies/%s/deployments", createdPol.ID), nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Security Admin was permitted to deploy policy! Expected 403 Forbidden, got %d", rec.Code)
	}

	// 5. SEPARATION OF DUTIES: Security Admin CANNOT rollback policies
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/policies/%s/rollback", createdPol.ID), nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Security Admin was permitted to rollback policy! Expected 403 Forbidden, got %d", rec.Code)
	}

	_ = store
}

func TestRBAC_SeparationOfDuties_PolicyApprover(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"
	envID := "env-prod-1"

	// Issue token with RolePolicyApprover
	approverToken, err := tm.GenerateToken("usr-approver-1", orgID, models.RolePolicyApprover, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. DUAL CONTROL: Policy Approver CANNOT author policies (PermPolicyWrite is denied)
	polPayload := []byte(fmt.Sprintf(`{
		"environment_id": "%s",
		"name": "unauthorized-policy-creation",
		"rules": []
	}`, envID))
	req := httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(polPayload))
	req.Header.Set("Authorization", "Bearer "+approverToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Policy Approver was permitted to create policy! Expected 403 Forbidden, got %d", rec.Code)
	}

	// 2. DUAL CONTROL: Policy Approver CANNOT register workloads
	wldPayload := []byte(fmt.Sprintf(`{
		"environment_id": "%s",
		"name": "unauthorized-workload",
		"spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/unauth"
	}`, envID))
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(wldPayload))
	req.Header.Set("Authorization", "Bearer "+approverToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Policy Approver was permitted to create workload! Expected 403 Forbidden, got %d", rec.Code)
	}

	// 3. Pre-create a policy draft in store to test deployment approval
	draftPolicy := &models.Policy{
		ID:             "pol-draft-approve-1",
		OrganizationID: orgID,
		EnvironmentID:  envID,
		Name:           "service-traffic-rule",
		Status:         "draft",
		CurrentVersion: 1,
		Rules: []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charge"},
				Action:              "ALLOW",
			},
		},
	}
	if err := store.CreatePolicy(context.Background(), draftPolicy); err != nil {
		t.Fatalf("Failed to seed policy: %v", err)
	}

	// 4. Policy Approver CAN deploy policies (PermPolicyDeploy is granted)
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/policies/%s/deployments", draftPolicy.ID), nil)
	req.Header.Set("Authorization", "Bearer "+approverToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("Policy Approver should be able to deploy policy, got status %d (body: %s)", rec.Code, rec.Body.String())
	}

	var deployResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &deployResp); err != nil {
		t.Fatalf("Failed to parse deployment response: %v", err)
	}
	if deployResp["status"] != "deployed" {
		t.Errorf("Expected deployment status 'deployed', got %v", deployResp["status"])
	}
}

func TestRBAC_ComplianceAuditor_ReadOnly(t *testing.T) {
	server, _, tm := setupTestServer(t)
	orgID := "org-acme-1"

	// Issue token with RoleAuditor
	auditorToken, err := tm.GenerateToken("usr-auditor-1", orgID, models.RoleAuditor, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Auditor CAN read workloads
	req := httptest.NewRequest(http.MethodGet, "/v1/workloads", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Auditor should be able to read workloads, got %d", rec.Code)
	}

	// 2. Auditor CAN read policies
	req = httptest.NewRequest(http.MethodGet, "/v1/policies", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Auditor should be able to read policies, got %d", rec.Code)
	}

	// 3. Auditor CAN read security telemetry
	req = httptest.NewRequest(http.MethodGet, "/v1/security/events", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Auditor should be able to read security events, got %d", rec.Code)
	}

	// 4. Auditor CAN read audit events
	req = httptest.NewRequest(http.MethodGet, "/v1/audit-events", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Auditor should be able to read audit events, got %d", rec.Code)
	}

	// 5. Auditor CANNOT modify workloads
	wldReq := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader([]byte(`{"name":"wld"}`)))
	wldReq.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, wldReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Auditor should not be allowed to create workloads, got %d", rec.Code)
	}

	// 6. Auditor CANNOT author policies
	polReq := httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader([]byte(`{"name":"pol"}`)))
	polReq.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, polReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Auditor should not be allowed to create policies, got %d", rec.Code)
	}

	// 7. Auditor CANNOT deploy policies
	depReq := httptest.NewRequest(http.MethodPost, "/v1/policies/pol-1/deployments", nil)
	depReq.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, depReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Auditor should not be allowed to deploy policies, got %d", rec.Code)
	}
}

func TestRBAC_RoleSwitching(t *testing.T) {
	server, store, tm := setupTestServer(t)

	// Register an admin user in store
	user := &models.User{
		ID:       "usr-switch-test",
		Email:    "switch@acme.com",
		FullName: "Switch Operator",
		Status:   "active",
	}
	_ = store.CreateUser(context.Background(), user)
	_ = store.CreateOrganizationMembership(context.Background(), &models.OrganizationMembership{
		ID:             "mem-switch-test",
		OrganizationID: "org-acme-1",
		UserID:         user.ID,
		RoleID:         models.RoleOrgAdmin,
	})

	initialToken, err := tm.GenerateToken(user.ID, "org-acme-1", models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate initial token: %v", err)
	}

	// 1. Switch to Security Administrator
	switchReq := []byte(`{"role":"security_admin"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/switch-role", bytes.NewReader(switchReq))
	req.Header.Set("Authorization", "Bearer "+initialToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for valid role switch, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var switchResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &switchResp); err != nil {
		t.Fatalf("Failed to parse switch role response: %v", err)
	}

	newToken, ok := switchResp["access_token"].(string)
	if !ok || newToken == "" {
		t.Fatal("Expected new access_token in switch response")
	}

	claims, err := tm.VerifyToken(newToken)
	if err != nil {
		t.Fatalf("Failed to verify switched token: %v", err)
	}
	if claims.Role != models.RoleSecurityAdmin {
		t.Errorf("Expected switched token role '%s', got '%s'", models.RoleSecurityAdmin, claims.Role)
	}

	// 2. Switch to invalid role name should return 400
	badReq := []byte(`{"role":"super_hacker"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/switch-role", bytes.NewReader(badReq))
	req.Header.Set("Authorization", "Bearer "+initialToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for invalid role name, got %d", rec.Code)
	}
}
