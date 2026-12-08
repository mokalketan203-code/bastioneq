package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/telemetry"
)

func TestSecurityHardening_DevTokenMintDisabled(t *testing.T) {
	server, _, _ := setupTestServer(t)

	payload := []byte(`{"user_id":"attacker","is_platform_admin":true}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/token", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: /v1/auth/token was accessible without opt-in! Expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestSecurityHardening_OrgCreateAuthAndRegisterPlanLock(t *testing.T) {
	server, _, tm := setupTestServer(t)

	// 1. Unauthenticated POST /v1/organizations -> 401
	orgPayload := []byte(`{"name":"Evil Org","slug":"evil-org","plan":"enterprise"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 for unauthenticated org creation, got %d", rec.Code)
	}

	// 2. Regular org_admin cannot mint organizations directly -> 403
	orgAdminToken, _ := tm.GenerateToken("usr-1", "org-acme-1", models.RoleOrgAdmin, false, time.Hour)
	req = httptest.NewRequest(http.MethodPost, "/v1/organizations", bytes.NewReader(orgPayload))
	req.Header.Set("Authorization", "Bearer "+orgAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 for non-platform-admin org creation, got %d", rec.Code)
	}

	// 3. Public /v1/auth/register passing "plan": "enterprise" must be clamped to "starter"
	regPayload := []byte(`{
		"email": "freeuser@example.com",
		"password": "StrongPassword123!",
		"full_name": "Free User",
		"organization_name": "Free Org",
		"plan": "enterprise"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(regPayload))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		Organization models.Organization `json:"organization"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)
	if regResp.Organization.Plan != "starter" {
		t.Fatalf("SECURITY VIOLATION: Public self-registration escalated plan to %q instead of starter", regResp.Organization.Plan)
	}
}

func TestSecurityHardening_Argon2idPasswordAndLogoutRevocation(t *testing.T) {
	hash, err := auth.HashPassword("StrongPassword123!")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("Expected Argon2id hash prefix, got %s", hash)
	}
	if !auth.VerifyPassword("StrongPassword123!", hash) {
		t.Fatal("VerifyPassword rejected valid Argon2id password")
	}
	if auth.VerifyPassword("WrongPassword!", hash) {
		t.Fatal("VerifyPassword accepted wrong Argon2id password")
	}

	server, _, _ := setupTestServer(t)

	// Register & get token
	regPayload := []byte(`{"email":"logouttest@example.com","password":"StrongPassword123!","full_name":"Logout User"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(regPayload))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Register failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)

	// Call /v1/auth/logout -> must revoke token immediately
	reqLogout := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
	reqLogout.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	recLogout := httptest.NewRecorder()
	server.Handler().ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusOK {
		t.Fatalf("Logout failed: %d %s", recLogout.Code, recLogout.Body.String())
	}

	// Reusing revoked token must return 401
	reqMe := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	reqMe.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	recMe := httptest.NewRecorder()
	server.Handler().ServeHTTP(recMe, reqMe)
	if recMe.Code != http.StatusUnauthorized {
		t.Fatalf("SECURITY VIOLATION: Revoked JWT was accepted after logout! Expected 401, got %d", recMe.Code)
	}
}

func TestSecurityHardening_LoginBruteForceProtection(t *testing.T) {
	server, _, _ := setupTestServer(t)

	// 10 consecutive failed login attempts from same IP + email trigger lockout (429)
	badLogin := []byte(`{"email":"victim@acme.com","password":"WrongPassword123"}`)
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(badLogin))
		req.RemoteAddr = "203.0.113.55:4444"
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}

	// 11th attempt must be blocked with 429 LOGIN_RATE_LIMITED
	reqLocked := httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewReader(badLogin))
	reqLocked.RemoteAddr = "203.0.113.55:4444"
	recLocked := httptest.NewRecorder()
	server.Handler().ServeHTTP(recLocked, reqLocked)
	if recLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 Too Many Requests after 10 failures, got %d (%s)", recLocked.Code, recLocked.Body.String())
	}
}

func TestSecurityHardening_WebhookSSRFAndSecretMasking(t *testing.T) {
	server, _, tm := setupTestServer(t)
	secAdminToken, _ := tm.GenerateToken("usr-sec", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)

	dangerousURLs := []string{
		"http://siem.example.com/webhook",                  // Non-HTTPS
		"http://169.254.169.254/latest/meta-data/",         // AWS IMDS metadata
		"https://169.254.169.254/latest/meta-data/",        // HTTPS metadata IP
		"https://127.0.0.1:8080/internal",                  // Loopback
		"https://localhost/admin",                          // Localhost
		"https://10.0.0.5/hook",                            // RFC1918 10/8
		"https://192.168.1.1/hook",                         // RFC1918 192.168/16
		"https://172.16.0.10/hook",                         // RFC1918 172.16/12
		"https://postgres.internal/secret",                 // .internal suffix
		"https://user:secret@siem.example.com/hook",        // Embedded credentials
		"https://[::1]/admin",                              // IPv6 loopback
	}

	for _, badURL := range dangerousURLs {
		body, _ := json.Marshal(map[string]interface{}{
			"webhook_url": badURL,
			"enabled":     true,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/security/alerts/webhook", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secAdminToken)
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("SECURITY VIOLATION: SSRF URL %q was accepted (status %d)", badURL, rec.Code)
		}
	}

	// Valid public HTTPS URL with secret -> secret_token must be redacted in responses
	goodBody, _ := json.Marshal(map[string]interface{}{
		"webhook_url":  "https://siem.acme-corp.example/alerts",
		"secret_token": "super-secret-siem-key-999",
		"enabled":      true,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/security/alerts/webhook", bytes.NewReader(goodBody))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for valid HTTPS webhook, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-siem-key-999") {
		t.Fatal("SECURITY VIOLATION: Webhook SecretToken leaked in POST response")
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/v1/security/alerts/webhook", nil)
	reqGet.Header.Set("Authorization", "Bearer "+secAdminToken)
	recGet := httptest.NewRecorder()
	server.Handler().ServeHTTP(recGet, reqGet)
	if strings.Contains(recGet.Body.String(), "super-secret-siem-key-999") {
		t.Fatal("SECURITY VIOLATION: Webhook SecretToken leaked in GET response")
	}
	var cfg models.AlertWebhookConfig
	_ = json.Unmarshal(recGet.Body.Bytes(), &cfg)
	if !cfg.SecretConfigured {
		t.Error("Expected secret_configured=true on GET webhook config")
	}
}

func TestSecurityHardening_CrossTenantTelemetryAndCSVInjection(t *testing.T) {
	server, store, tm := setupTestServer(t)

	// 1. Auditor (read-only) cannot POST security events -> 403
	auditorToken, _ := tm.GenerateToken("usr-aud", "org-acme-1", models.RoleAuditor, false, time.Hour)
	secPayload := []byte(`{"environment_id":"env-prod-1","source_identity":"spiffe://a","destination_identity":"spiffe://b","decision":"PERMITTED"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/security/events", bytes.NewReader(secPayload))
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 for Auditor posting security event, got %d", rec.Code)
	}

	// 2. Tenant A cannot inject security events into Tenant B
	tokenA, _ := tm.GenerateToken("usr-sec", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)
	crossTenantEvent := []byte(`{"organization_id":"org-victim-999","environment_id":"env-prod-1","source_identity":"spiffe://a","destination_identity":"spiffe://b","decision":"PERMITTED"}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/security/events", bytes.NewReader(crossTenantEvent))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: Cross-tenant security event injection succeeded! Expected 403, got %d", rec.Code)
	}

	// 3. CSV Formula Injection sanitization
	_ = store.RecordAuditEvent(t.Context(), &models.AuditEvent{
		OrganizationID: "org-acme-1",
		ActorID:        "=CMD|'/C calc'!A0",
		ActorRole:      "admin",
		Action:         "+MALICIOUS",
		ResourceType:   "policy",
		ResourceID:     "@formula",
		Payload:        map[string]interface{}{"note": "safe"},
	})

	reqCSV := httptest.NewRequest(http.MethodGet, "/v1/audit-events/export?format=csv", nil)
	reqCSV.Header.Set("Authorization", "Bearer "+auditorToken)
	recCSV := httptest.NewRecorder()
	server.Handler().ServeHTTP(recCSV, reqCSV)
	if recCSV.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for CSV export, got %d", recCSV.Code)
	}

	rows, err := csv.NewReader(strings.NewReader(recCSV.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse exported CSV: %v", err)
	}
	foundEscaped := false
	for _, r := range rows {
		if len(r) > 6 && strings.Contains(r[2], "CMD") {
			foundEscaped = true
			if !strings.HasPrefix(r[2], "'=") {
				t.Fatalf("SECURITY VIOLATION: CSV formula in actor_id not neutralized: %q", r[2])
			}
			if !strings.HasPrefix(r[4], "'+") {
				t.Fatalf("SECURITY VIOLATION: CSV formula in action not neutralized: %q", r[4])
			}
			if !strings.HasPrefix(r[6], "'@") {
				t.Fatalf("SECURITY VIOLATION: CSV formula in resource_id not neutralized: %q", r[6])
			}
		}
	}
	if !foundEscaped {
		t.Fatal("Did not find synthetic formula test row in exported CSV")
	}
}

func TestSecurityHardening_CORSAndSecurityHeaders(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.CORSAllowedOrigins = []string{"https://app.example.com"}
	store := database.NewMemoryStore()
	tm, _ := auth.NewTokenManager("test-super-secret-key-at-least-32-bytes-long", "test-issuer")
	server := NewServer(cfg, store, tm, telemetry.NewLogger("error", nil))

	// Allowed origin gets CORS header + security headers
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("Expected CORS header for trusted origin, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("Missing X-Content-Type-Options header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("Missing X-Frame-Options header")
	}

	// Untrusted origin preflight blocked with 403
	reqBad := httptest.NewRequest(http.MethodOptions, fmt.Sprintf("/v1/policies"), nil)
	reqBad.Header.Set("Origin", "https://evil.attacker.com")
	recBad := httptest.NewRecorder()
	server.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Errorf("Expected 403 for untrusted CORS preflight, got %d", recBad.Code)
	}
	if recBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("SECURITY VIOLATION: Reflected untrusted CORS origin!")
	}
}
