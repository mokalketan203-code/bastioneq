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
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)

	// 1. Create Organization A
	orgAPayload := []byte(`{"name":"Acme Corp","slug":"acme-corp","plan":"business"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgAPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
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
	req.Header.Set("Authorization", "Bearer "+platformToken)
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
	req.Header.Set("Authorization", "Bearer "+platformToken)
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
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)

	// Create Organization
	orgPayload := []byte(`{"name":"CyberCorp","slug":"cybercorp"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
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
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)

	// 1. Setup Organization & Environment
	orgPayload := []byte(`{"name":"Fintech Security","slug":"fintech-sec"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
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
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)

	// Create Organization
	orgPayload := []byte(`{"name":"AuditCo","slug":"auditco"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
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

func TestSecurityRejectionsAndValidation(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// 1. Unauthenticated request to /v1/workloads -> 401 Unauthorized
	req := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for unauthenticated request, got %d", rec.Code)
	}

	// 2. Setup Tenant A
	platformToken, _ := tm.GenerateToken("root", "", models.RolePlatformAdmin, true, time.Hour)
	orgAPayload := []byte(`{"name":"Tenant Alpha","slug":"tenant-alpha"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgAPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var orgA models.Organization
	_ = json.Unmarshal(rec.Body.Bytes(), &orgA)

	tokenA, _ := tm.GenerateToken("admin-alpha", orgA.ID, models.RoleOrgAdmin, false, time.Hour)

	envAPayload := []byte(`{"organization_id":"` + orgA.ID + `","name":"prod","trust_domain":"alpha.mesh"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envAPayload))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var envA models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &envA)

	// 3. Setup Tenant B
	orgBPayload := []byte(`{"name":"Tenant Beta","slug":"tenant-beta"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgBPayload))
	req.Header.Set("Authorization", "Bearer "+platformToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var orgB models.Organization
	_ = json.Unmarshal(rec.Body.Bytes(), &orgB)

	tokenB, _ := tm.GenerateToken("admin-beta", orgB.ID, models.RoleOrgAdmin, false, time.Hour)

	envBPayload := []byte(`{"organization_id":"` + orgB.ID + `","name":"prod","trust_domain":"beta.mesh"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(envBPayload))
	req.Header.Set("Authorization", "Bearer "+tokenB)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var envB models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &envB)

	// 4. Cross-Tenant Workload Creation: Token A attempts to create workload in Tenant B's environment
	crossTenantWld := []byte(`{
		"environment_id":"` + envB.ID + `",
		"name":"injected-service",
		"spiffe_id":"spiffe://beta.mesh/ns/prod/sa/injected-service"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(crossTenantWld))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("SECURITY VIOLATION: Cross-tenant workload creation succeeded! Expected 404, got %d", rec.Code)
	}

	// 5. Invalid SPIFFE Scheme -> 400 Bad Request
	invalidSchemePayload := []byte(`{
		"environment_id":"` + envA.ID + `",
		"name":"bad-scheme",
		"spiffe_id":"https://alpha.mesh/ns/prod/sa/bad-scheme"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(invalidSchemePayload))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for invalid SPIFFE scheme, got %d", rec.Code)
	}

	// 6. Policy with empty name or missing rules -> 400 Bad Request
	emptyPolicyPayload := []byte(`{
		"environment_id":"` + envA.ID + `",
		"name":"",
		"rules":[]
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies", bytes.NewReader(emptyPolicyPayload))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for empty policy name/rules, got %d", rec.Code)
	}

	// 7. Policy simulation for non-existent policy -> 404 Not Found
	simNonExistent := []byte(`{
		"source_spiffe_id":"spiffe://alpha.mesh/ns/prod/sa/s1",
		"destination_spiffe_id":"spiffe://alpha.mesh/ns/prod/sa/s2",
		"protocol":"http",
		"method":"GET",
		"path":"/"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/policies/non-existent-pol/simulate", bytes.NewReader(simNonExistent))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("Expected 404 Not Found for non-existent policy simulation, got %d", rec.Code)
	}
}

func TestAgentEndpoints_HeartbeatAndConfig(t *testing.T) {
	server, store, tm := setupTestServer(t)

	// Baseline seed has org-acme-1 with workload wld-orders-1
	token, err := tm.GenerateToken("agent-runner", "org-acme-1", models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Heartbeat without token -> 401
	hbPayload := []byte(`{"workload_id":"wld-orders-1","spiffe_id":"spiffe://prod.acme.securemesh/ns/prod/sa/order-service","active_config_version":"v1.0"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/agent/heartbeat", bytes.NewReader(hbPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized without token, got %d", rec.Code)
	}

	// 2. Heartbeat with valid token -> 200 OK
	req = httptest.NewRequest(http.MethodPost, "/v1/agent/heartbeat", bytes.NewReader(hbPayload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for heartbeat, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var hbResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &hbResp); err != nil {
		t.Fatalf("Failed to parse heartbeat response: %v", err)
	}
	if hbResp["status"] != "ok" {
		t.Errorf("Expected status 'ok', got %v", hbResp["status"])
	}

	// 3. Verify workload record in store updated
	wld, err := store.GetWorkload(t.Context(), "org-acme-1", "wld-orders-1")
	if err != nil {
		t.Fatalf("Failed to retrieve updated workload: %v", err)
	}
	if wld.LastHeartbeat == nil {
		t.Error("Expected LastHeartbeat to be set after heartbeat")
	}
	if wld.ActiveConfigVersion != "v1.0" {
		t.Errorf("Expected ActiveConfigVersion 'v1.0', got %q", wld.ActiveConfigVersion)
	}

	// 4. Config sync without token -> 401
	req = httptest.NewRequest(http.MethodGet, "/v1/agent/config/wld-orders-1", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for config without token, got %d", rec.Code)
	}

	// 5. Config sync with valid token -> 200 OK
	req = httptest.NewRequest(http.MethodGet, "/v1/agent/config/wld-orders-1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for config, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var cfgResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("Failed to parse config response: %v", err)
	}
	if cfgResp["workload_id"] != "wld-orders-1" {
		t.Errorf("Expected workload_id 'wld-orders-1', got %v", cfgResp["workload_id"])
	}
	if cfgResp["bootstrap_yaml"] == "" {
		t.Error("Expected non-empty bootstrap_yaml")
	}

	// 6. Config sync cross-tenant check (Tenant B token cannot access Tenant A workload)
	tokenB, _ := tm.GenerateToken("user-b", "org-beta-other", models.RoleOrgAdmin, false, time.Hour)
	req = httptest.NewRequest(http.MethodGet, "/v1/agent/config/wld-orders-1", nil)
	req.Header.Set("Authorization", "Bearer "+tokenB)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("Expected 404 Not Found for cross-tenant config request, got %d", rec.Code)
	}
}

func TestAuthFlows_RegistrationLoginMe(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// 1. Validation: password < 8 chars -> 400
	shortPwdBody := []byte(`{"email":"bob@example.com","password":"short","full_name":"Bob Short"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(shortPwdBody))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for short password, got %d", rec.Code)
	}

	// 2. Validation: invalid email -> 400
	badEmailBody := []byte(`{"email":"not-an-email","password":"securepassword123","full_name":"Bad Email"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(badEmailBody))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for malformed email, got %d", rec.Code)
	}

	// 3. Successful Registration
	regBody := []byte(`{
		"email": "carol@initech.com",
		"password": "SuperSecretPassword123!",
		"full_name": "Carol Danvers",
		"organization_name": "Initech Systems",
		"plan": "enterprise"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(regBody))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created on registration, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var regResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("Failed to parse registration response: %v", err)
	}
	token, ok := regResp["access_token"].(string)
	if !ok || token == "" {
		t.Fatal("Expected non-empty access_token in registration response")
	}
	claims, err := tm.VerifyToken(token)
	if err != nil {
		t.Fatalf("Registration returned invalid JWT token: %v", err)
	}
	if claims.Role != models.RoleOrgOwner {
		t.Errorf("Expected role %s, got %s", models.RoleOrgOwner, claims.Role)
	}

	// 4. Duplicate Registration Rejection -> 409 Conflict
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(regBody))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict for duplicate registration, got %d", rec.Code)
	}

	// 5. Login with seeded demo user (admin@acme.com / admin123)
	loginAdminBody := []byte(`{"email":"admin@acme.com","password":"admin123"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(loginAdminBody))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for demo admin login, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 6. Login with newly registered user
	loginCarolBody := []byte(`{"email":"carol@initech.com","password":"SuperSecretPassword123!"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(loginCarolBody))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for registered user login, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 7. Negative Login: Wrong password -> 401
	badPwdLogin := []byte(`{"email":"carol@initech.com","password":"WrongPassword!"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(badPwdLogin))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 Unauthorized for bad password, got %d", rec.Code)
	}

	// 8. Negative Login: Unknown user -> 401
	unknownUserLogin := []byte(`{"email":"ghost@initech.com","password":"AnyPassword123"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(unknownUserLogin))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 Unauthorized for unknown user, got %d", rec.Code)
	}

	// 9. GET /v1/auth/me without token -> 401
	req = httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 Unauthorized for /v1/auth/me without token, got %d", rec.Code)
	}

	// 10. GET /v1/auth/me with valid token -> 200 OK
	req = httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for /v1/auth/me with token, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var meResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("Failed to parse /v1/auth/me response: %v", err)
	}
	userObj, ok := meResp["user"].(map[string]interface{})
	if !ok || userObj["email"] != "carol@initech.com" {
		t.Fatalf("Expected user email carol@initech.com in /v1/auth/me, got: %v", userObj)
	}
	orgObj, ok := meResp["organization"].(map[string]interface{})
	if !ok || orgObj["name"] != "Initech Systems" {
		t.Fatalf("Expected organization name Initech Systems in /v1/auth/me, got: %v", orgObj)
	}
}
