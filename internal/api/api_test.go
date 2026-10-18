package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/policy"
	"github.com/securemesh/securemesh/internal/telemetry"
)

func setupTestServer(t *testing.T) (*Server, *database.MemoryStore, *auth.TokenManager) {
	cfg := config.DefaultConfig()
	store := database.NewMemoryStore()
	tm, err := auth.NewTokenManager("test-super-secret-key-at-least-32-bytes-long", "test-issuer")
	if err != nil {
		t.Fatalf("Failed to create token manager: %v", err)
	}
	logger := telemetry.NewLogger("error", nil)
	server := NewServer(cfg, store, tm, logger)
	return server, store, tm
}

func TestHealthEndpoints(t *testing.T) {
	server, store, _ := setupTestServer(t)

	// Liveness check
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for /healthz, got %d", rec.Code)
	}

	// Readiness check (healthy)
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for /readyz, got %d", rec.Code)
	}

	// Readiness check (database degraded)
	store.SetHealthy(false)
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Expected 503 Service Unavailable for degraded /readyz, got %d", rec.Code)
	}
}

func TestOrganizationLifecycleAndCrossTenantIsolation(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// 1. Create Organization A
	orgAPayload := []byte(`{"name":"Acme Corp","slug":"acme-corp","plan":"business"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgAPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var orgA models.Organization
	if err := json.Unmarshal(rec.Body.Bytes(), &orgA); err != nil {
		t.Fatalf("Failed to parse Org A response: %v", err)
	}

	// 2. Create Organization B
	orgBPayload := []byte(`{"name":"Beta Industries","slug":"beta-ind","plan":"starter"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgBPayload))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for Org B, got %d", rec.Code)
	}

	var orgB models.Organization
	if err := json.Unmarshal(rec.Body.Bytes(), &orgB); err != nil {
		t.Fatalf("Failed to parse Org B response: %v", err)
	}

	// 3. Duplicate Slug check
	req = httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgAPayload))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict for duplicate slug, got %d", rec.Code)
	}

	// 4. Generate token for Admin of Org A
	tokenA, _ := tm.GenerateToken("user-a", orgA.ID, models.RoleOrgAdmin, false, time.Hour)

	// 5. User A retrieves their own organization -> Success
	req = httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgA.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for Org A member fetching Org A, got %d", rec.Code)
	}

	// 6. NEGATIVE SECURITY TEST: User A attempts to inspect Org B -> Must return 404 (IDOR Prevention)
	req = httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgB.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("SECURITY VIOLATION: Cross-tenant access succeeded! Expected 404, got %d", rec.Code)
	}

	// 7. Platform Admin can inspect Org B
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)
	req = httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgB.ID, nil)
	req.Header.Set("Authorization", "Bearer "+platformToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for Platform Admin fetching Org B, got %d", rec.Code)
	}
}

func TestEnvironmentAuthorizationAndRBAC(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// Create Organization
	orgPayload := []byte(`{"name":"CyberCorp","slug":"cybercorp"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var org models.Organization
	_ = json.Unmarshal(rec.Body.Bytes(), &org)

	// Admin Token (has env:write)
	adminToken, _ := tm.GenerateToken("admin-1", org.ID, models.RoleOrgAdmin, false, time.Hour)
	// Auditor Token (has env:read, lacks env:write)
	auditorToken, _ := tm.GenerateToken("auditor-1", org.ID, models.RoleAuditor, false, time.Hour)

	// 1. Auditor attempts to create an environment -> Expected 403 Forbidden
	envPayload := []byte(`{"organization_id":"` + org.ID + `","name":"prod-us","trust_domain":"prod.cybercorp"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envPayload))
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Auditor created environment! Expected 403, got %d", rec.Code)
	}

	// 2. Admin creates an environment -> Expected 201 Created
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for environment, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 3. Auditor can read environments
	req = httptest.NewRequest(http.MethodGet, "/v1/environments?organization_id="+org.ID, nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for auditor reading environments, got %d", rec.Code)
	}

	var envs []*models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &envs)
	if len(envs) != 1 || envs[0].Name != "prod-us" {
		t.Fatalf("Expected 1 environment named 'prod-us', got %v", envs)
	}
}

func TestWorkloadAndPolicyLifecycle(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// 1. Setup Organization & Environment
	orgPayload := []byte(`{"name":"Fintech Security","slug":"fintech-sec"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var org models.Organization
	_ = json.Unmarshal(rec.Body.Bytes(), &org)

	adminToken, _ := tm.GenerateToken("admin-sec", org.ID, models.RoleOrgAdmin, false, time.Hour)

	envPayload := []byte(`{"organization_id":"` + org.ID + `","name":"prod-cloud","trust_domain":"prod.fintech.securemesh"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var env models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &env)

	// 2. Register Workload with valid SPIFFE ID
	wldPayload := []byte(`{
		"environment_id":"` + env.ID + `",
		"name":"payments-core",
		"spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/payments-core"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(wldPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for workload, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 3. NEGATIVE SECURITY TEST: Register Workload with foreign/spoofed trust domain -> Must fail with 400
	spoofedPayload := []byte(`{
		"environment_id":"` + env.ID + `",
		"name":"evil-imposter",
		"spiffe_id":"spiffe://malicious.trustdomain/ns/prod/sa/attacker"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(spoofedPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("SECURITY VIOLATION: Spoofed SPIFFE ID was registered! Expected 400, got %d", rec.Code)
	}

	// 4. Create Policy Draft
	policyPayload := []byte(`{
		"environment_id":"` + env.ID + `",
		"name":"orders-to-payments-policy",
		"rules":[
			{
				"source_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/orders",
				"destination_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/payments-core",
				"protocol":"http",
				"methods":["POST"],
				"paths":["/v1/charges"],
				"action":"ALLOW"
			}
		]
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(policyPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for policy, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var pol models.Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)

	// 5. Test Dry-Run Simulation: Authorized Request
	simPayload := []byte(`{
		"source_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/orders",
		"destination_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/payments-core",
		"protocol":"http",
		"method":"POST",
		"path":"/v1/charges"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/"+pol.ID+"/simulate", bytes.NewReader(simPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	var simResp policy.SimulationResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if !simResp.Allowed || simResp.Decision != "PERMITTED" {
		t.Fatalf("Expected PERMITTED simulation result, got %s", simResp.Decision)
	}

	// 6. Test Dry-Run Simulation: Unauthorized Request (Default-Deny)
	unauthSimPayload := []byte(`{
		"source_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/unknown-hacker",
		"destination_spiffe_id":"spiffe://prod.fintech.securemesh/ns/prod/sa/payments-core",
		"protocol":"http",
		"method":"POST",
		"path":"/v1/charges"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/"+pol.ID+"/simulate", bytes.NewReader(unauthSimPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Allowed || simResp.Decision != "DENIED_DEFAULT" {
		t.Fatalf("SECURITY VIOLATION: Default-Deny simulation failed! Expected DENIED_DEFAULT, got %s", simResp.Decision)
	}

	// 7. Deploy Policy -> Compiles to Envoy xDS Dynamic Configuration
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/"+pol.ID+"/deployments", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("Expected 202 Accepted for policy deployment, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var deployRes map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &deployRes)
	if deployRes["config_hash"] == "" {
		t.Fatal("Expected config_hash in deployment response")
	}
}

func TestAuditLogGeneration(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// Create Organization
	orgPayload := []byte(`{"name":"AuditCo","slug":"auditco"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var org models.Organization
	_ = json.Unmarshal(rec.Body.Bytes(), &org)

	adminToken, _ := tm.GenerateToken("admin-audit", org.ID, models.RoleOrgAdmin, false, time.Hour)

	// Query audit events
	req = httptest.NewRequest(http.MethodGet, "/v1/audit-events", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for audit events query, got %d", rec.Code)
	}

	var auditEvents []*models.AuditEvent
	if err := json.Unmarshal(rec.Body.Bytes(), &auditEvents); err != nil {
		t.Fatalf("Failed to parse audit events: %v", err)
	}

	if len(auditEvents) == 0 {
		t.Fatal("Expected at least 1 audit event for organization creation, got 0")
	}

	if auditEvents[0].Action != "ORGANIZATION_CREATE" {
		t.Errorf("Expected action ORGANIZATION_CREATE, got %s", auditEvents[0].Action)
	}
	if auditEvents[0].PayloadHash == "" {
		t.Error("Expected cryptographic payload hash on audit event, got empty")
	}
}
