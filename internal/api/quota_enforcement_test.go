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

	"github.com/securemesh/securemesh/internal/models"
)

func TestAPI_QuotaEnforcement_Environments(t *testing.T) {
	server, store, tm := setupTestServer(t)
	ctx := context.Background()
	orgID := "org-acme-1"

	// Set plan to starter (MaxEnvironments = 2)
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil {
		t.Fatalf("Failed to fetch org: %v", err)
	}
	org.Plan = "starter"

	token, _ := tm.GenerateToken("usr-admin", orgID, models.RoleOrgAdmin, false, time.Hour)

	// Currently seeded: 1 environment (env-prod-1).
	// Create second environment -> Should SUCCEED (2/2)
	createPayload := []byte(fmt.Sprintf(`{
		"organization_id": "%s",
		"name": "staging-env",
		"trust_domain": "staging.acme.securemesh"
	}`, orgID))

	req := httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(createPayload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for 2nd environment, got %d: %s", rec.Code, rec.Body.String())
	}

	// Try to create third environment -> Should FAIL with 403 QUOTA_EXCEEDED (3 > 2)
	createPayload3 := []byte(fmt.Sprintf(`{
		"organization_id": "%s",
		"name": "dev-env",
		"trust_domain": "dev.acme.securemesh"
	}`, orgID))

	req3 := httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(createPayload3))
	req3.Header.Set("Authorization", "Bearer "+token)
	rec3 := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for exceeding environment quota, got %d: %s", rec3.Code, rec3.Body.String())
	}

	var errResp map[string]interface{}
	_ = json.Unmarshal(rec3.Body.Bytes(), &errResp)
	if errResp["error_code"] != "QUOTA_EXCEEDED" {
		t.Errorf("Expected error_code QUOTA_EXCEEDED, got %v", errResp["error_code"])
	}

	// Upgrade organization to business (MaxEnvironments = 10)
	org.Plan = "business"

	// Try creating 3rd environment again -> Should SUCCEED
	reqSuccess := httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(createPayload3))
	reqSuccess.Header.Set("Authorization", "Bearer "+token)
	recSuccess := httptest.NewRecorder()
	server.Handler().ServeHTTP(recSuccess, reqSuccess)

	if recSuccess.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created after plan upgrade, got %d: %s", recSuccess.Code, recSuccess.Body.String())
	}
}

func TestAPI_QuotaEnforcement_Workloads(t *testing.T) {
	server, store, tm := setupTestServer(t)
	ctx := context.Background()
	orgID := "org-acme-1"

	// Set plan to starter (MaxWorkloads = 20)
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil {
		t.Fatalf("Failed to fetch org: %v", err)
	}
	org.Plan = "starter"

	token, _ := tm.GenerateToken("usr-admin", orgID, models.RoleOrgAdmin, false, time.Hour)

	// Currently seeded: 2 workloads (wld-orders-1, wld-payment-1).
	// Create 18 more workloads to reach 20
	for i := 3; i <= 20; i++ {
		payload := []byte(fmt.Sprintf(`{
			"environment_id": "env-prod-1",
			"name": "workload-%d",
			"spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/workload-%d"
		}`, i, i))

		req := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Expected 201 for workload-%d, got %d: %s", i, rec.Code, rec.Body.String())
		}
	}

	// Attempting 21st workload should fail with 403 QUOTA_EXCEEDED
	failPayload := []byte(`{
		"environment_id": "env-prod-1",
		"name": "workload-21",
		"spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/workload-21"
	}`)
	reqFail := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(failPayload))
	reqFail.Header.Set("Authorization", "Bearer "+token)
	recFail := httptest.NewRecorder()
	server.Handler().ServeHTTP(recFail, reqFail)

	if recFail.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for exceeding workload quota, got %d: %s", recFail.Code, recFail.Body.String())
	}

	var errResp map[string]interface{}
	_ = json.Unmarshal(recFail.Body.Bytes(), &errResp)
	if errResp["error_code"] != "QUOTA_EXCEEDED" {
		t.Errorf("Expected error_code QUOTA_EXCEEDED, got %v", errResp["error_code"])
	}
}

func TestAPI_QuotaEnforcement_AuditExport(t *testing.T) {
	server, store, tm := setupTestServer(t)
	ctx := context.Background()
	orgID := "org-acme-1"

	token, _ := tm.GenerateToken("usr-auditor", orgID, models.RoleAuditor, false, time.Hour)

	// Set plan to starter (AuditExport: false)
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil {
		t.Fatalf("Failed to fetch org: %v", err)
	}
	org.Plan = "starter"

	reqCSV := httptest.NewRequest(http.MethodGet, "/v1/audit-events/export?format=csv", nil)
	reqCSV.Header.Set("Authorization", "Bearer "+token)
	recCSV := httptest.NewRecorder()
	server.Handler().ServeHTTP(recCSV, reqCSV)

	if recCSV.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for CSV export on starter plan, got %d: %s", recCSV.Code, recCSV.Body.String())
	}

	// Switch back to business (AuditExport: true)
	org.Plan = "business"

	recCSVSuccess := httptest.NewRecorder()
	server.Handler().ServeHTTP(recCSVSuccess, reqCSV)

	if recCSVSuccess.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for CSV export on business plan, got %d: %s", recCSVSuccess.Code, recCSVSuccess.Body.String())
	}
}

func TestAPI_QuotaEnforcement_Policies(t *testing.T) {
	server, store, tm := setupTestServer(t)
	ctx := context.Background()
	orgID := "org-acme-1"

	// Set plan to starter (MaxPolicies = 50)
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil {
		t.Fatalf("Failed to fetch org: %v", err)
	}
	org.Plan = "starter"

	token, _ := tm.GenerateToken("usr-owner", orgID, models.RoleOrgOwner, false, time.Hour)

	// Currently seeded: 1 policy (pol-orders-to-payment)
	// Create 49 more policies to reach 50
	for i := 2; i <= 50; i++ {
		payload := []byte(fmt.Sprintf(`{
			"environment_id": "env-prod-1",
			"name": "policy-rule-%d",
			"rules": [
				{
					"source_spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/svc-a",
					"destination_spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/svc-b",
					"protocol": "tcp",
					"ports": [%d],
					"action": "ALLOW"
				}
			]
		}`, i, 8000+i))

		req := httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Expected 201 for policy-rule-%d, got %d: %s", i, rec.Code, rec.Body.String())
		}
	}

	// 51st policy should fail with 403 QUOTA_EXCEEDED
	failPayload := []byte(`{
		"environment_id": "env-prod-1",
		"name": "policy-rule-51",
		"rules": [
			{
				"source_spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/svc-a",
				"destination_spiffe_id": "spiffe://prod.acme.securemesh/ns/default/sa/svc-b",
				"protocol": "tcp",
				"ports": [8051],
				"action": "ALLOW"
			}
		]
	}`)
	reqFail := httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(failPayload))
	reqFail.Header.Set("Authorization", "Bearer "+token)
	reqFail.Header.Set("Content-Type", "application/json")
	recFail := httptest.NewRecorder()
	server.Handler().ServeHTTP(recFail, reqFail)

	if recFail.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for exceeding policy quota, got %d: %s", recFail.Code, recFail.Body.String())
	}

	var errResp map[string]interface{}
	_ = json.Unmarshal(recFail.Body.Bytes(), &errResp)
	if errResp["error_code"] != "QUOTA_EXCEEDED" {
		t.Errorf("Expected error_code QUOTA_EXCEEDED, got %v", errResp["error_code"])
	}
}
