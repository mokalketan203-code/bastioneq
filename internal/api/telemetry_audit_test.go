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

	"github.com/securemesh/securemesh/internal/models"
)

func TestSecurity_TelemetryRecordingAndFiltering(t *testing.T) {
	server, _, tm := setupTestServer(t)

	token, err := tm.GenerateToken("usr-admin-1", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Record multiple security events with different decisions and severities
	eventsToRecord := []map[string]interface{}{
		{
			"environment_id":       "env-prod-1",
			"source_identity":      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			"destination_identity": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			"protocol":             "http",
			"method":               "POST",
			"path":                 "/v1/charges",
			"decision":             "PERMITTED",
			"severity":             "INFO",
		},
		{
			"environment_id":       "env-prod-1",
			"source_identity":      "spiffe://prod.acme.securemesh/ns/untrusted/sa/unknown-caller",
			"destination_identity": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			"protocol":             "http",
			"method":               "DELETE",
			"path":                 "/v1/charges/all",
			"decision":             "DENIED_UNAUTHORIZED",
			"severity":             "CRITICAL",
		},
		{
			"environment_id":       "env-prod-1",
			"source_identity":      "spiffe://prod.acme.securemesh/ns/legacy/sa/old-service",
			"destination_identity": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			"protocol":             "http",
			"method":               "GET",
			"path":                 "/v1/status",
			"decision":             "DENIED_EXPIRED_CERT",
			"severity":             "CRITICAL",
		},
	}

	for _, ev := range eventsToRecord {
		body, _ := json.Marshal(ev)
		req := httptest.NewRequest(http.MethodPost, "/v1/security/events", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("Failed to record security event: %d, body: %s", rec.Code, rec.Body.String())
		}
	}

	// 2. Query all events
	req := httptest.NewRequest(http.MethodGet, "/v1/security/events", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from GET /v1/security/events, got %d", rec.Code)
	}

	var allEvs []*models.SecurityEvent
	_ = json.Unmarshal(rec.Body.Bytes(), &allEvs)
	if len(allEvs) < 3 {
		t.Fatalf("Expected at least 3 events, got %d", len(allEvs))
	}

	// 3. Filter by decision = DENIED_UNAUTHORIZED
	req = httptest.NewRequest(http.MethodGet, "/v1/security/events?decision=DENIED_UNAUTHORIZED", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	var deniedEvs []*models.SecurityEvent
	_ = json.Unmarshal(rec.Body.Bytes(), &deniedEvs)
	for _, ev := range deniedEvs {
		if ev.Decision != "DENIED_UNAUTHORIZED" {
			t.Errorf("Expected only DENIED_UNAUTHORIZED events, got %s", ev.Decision)
		}
	}

	// 4. Filter by severity = CRITICAL
	req = httptest.NewRequest(http.MethodGet, "/v1/security/events?severity=CRITICAL", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	var critEvs []*models.SecurityEvent
	_ = json.Unmarshal(rec.Body.Bytes(), &critEvs)
	if len(critEvs) < 2 {
		t.Fatalf("Expected at least 2 CRITICAL events, got %d", len(critEvs))
	}
	for _, ev := range critEvs {
		if ev.Severity != "CRITICAL" {
			t.Errorf("Expected only CRITICAL severity, got %s", ev.Severity)
		}
	}
}

func TestSecurity_StatsCalculation(t *testing.T) {
	server, _, tm := setupTestServer(t)

	token, _ := tm.GenerateToken("usr-admin-1", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)

	req := httptest.NewRequest(http.MethodGet, "/v1/security/stats", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/security/stats, got %d: %s", rec.Code, rec.Body.String())
	}

	var stats models.SecurityStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("Failed to decode security stats: %v", err)
	}

	if stats.TotalEvents <= 0 {
		t.Errorf("Expected TotalEvents > 0, got %d", stats.TotalEvents)
	}
	if stats.DecisionsBreakdown == nil || stats.SeverityBreakdown == nil {
		t.Errorf("Expected breakdowns populated, got nil")
	}
}

func TestAudit_VerificationAndExport_JSONAndCSV(t *testing.T) {
	server, _, tm := setupTestServer(t)

	auditorToken, _ := tm.GenerateToken("usr-auditor-1", "org-acme-1", models.RoleAuditor, false, time.Hour)

	// 1. JSON Export & Cryptographic Verification
	req := httptest.NewRequest(http.MethodGet, "/v1/audit-events/export?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/audit-events/export?format=json, got %d: %s", rec.Code, rec.Body.String())
	}

	var report models.AuditVerificationReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("Failed to parse audit verification report: %v", err)
	}

	if report.TotalRecords == 0 {
		t.Errorf("Expected records in audit report, got 0")
	}
	if !report.AllHashesValid {
		t.Errorf("Expected AllHashesValid == true, got false")
	}
	if report.IntegrityStatus != "VERIFIED_UNMODIFIED" {
		t.Errorf("Expected IntegrityStatus == 'VERIFIED_UNMODIFIED', got '%s'", report.IntegrityStatus)
	}

	// 2. CSV Export
	req = httptest.NewRequest(http.MethodGet, "/v1/audit-events/export?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for CSV audit export, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Errorf("Expected text/csv content type, got '%s'", ct)
	}

	csvReader := csv.NewReader(rec.Body)
	records, err := csvReader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse exported CSV: %v", err)
	}

	if len(records) < 2 { // At least header + 1 record
		t.Fatalf("Expected CSV header and rows, got %d rows", len(records))
	}
	header := records[0]
	if header[0] != "id" || header[9] != "hash_verified" || header[10] != "payload_json" {
		t.Errorf("Unexpected CSV header format: %v", header)
	}

	// 3. Dedicated Integrity Verification Endpoint
	req = httptest.NewRequest(http.MethodGet, "/v1/audit-events/verify", nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/audit-events/verify, got %d", rec.Code)
	}

	var verifyResp map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &verifyResp)
	if verifyResp["integrity_status"] != "VERIFIED_UNMODIFIED" {
		t.Errorf("Expected integrity_status 'VERIFIED_UNMODIFIED', got %v", verifyResp["integrity_status"])
	}
	if verifyResp["tampered_events"] != float64(0) {
		t.Errorf("Expected 0 tampered events, got %v", verifyResp["tampered_events"])
	}
}

func TestAlertWebhook_LifecycleAndTestDispatch(t *testing.T) {
	server, _, tm := setupTestServer(t)

	secAdminToken, _ := tm.GenerateToken("usr-admin-1", "org-acme-1", models.RoleSecurityAdmin, false, time.Hour)

	// 1. Get initial webhook config -> empty / disabled
	req := httptest.NewRequest(http.MethodGet, "/v1/security/alerts/webhook", nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from GET /v1/security/alerts/webhook, got %d", rec.Code)
	}

	var initCfg models.AlertWebhookConfig
	_ = json.Unmarshal(rec.Body.Bytes(), &initCfg)
	if initCfg.Enabled {
		t.Errorf("Expected initial webhook to be disabled")
	}

	// 2. Configure SIEM webhook URL
	savePayload := map[string]interface{}{
		"webhook_url":   "https://siem.internal.acme.com/api/v1/alerts",
		"secret_token":  "siem-super-secret-token",
		"enabled":       true,
		"events_filter": []string{"CRITICAL", "DENIED_UNAUTHORIZED"},
	}
	b, _ := json.Marshal(savePayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/security/alerts/webhook", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from POST /v1/security/alerts/webhook, got %d: %s", rec.Code, rec.Body.String())
	}

	var saved models.AlertWebhookConfig
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)
	if saved.WebhookURL != "https://siem.internal.acme.com/api/v1/alerts" || !saved.Enabled {
		t.Errorf("Webhook config did not save correctly: %+v", saved)
	}

	// 3. Test alert dispatch
	req = httptest.NewRequest(http.MethodPost, "/v1/security/alerts/test", nil)
	req.Header.Set("Authorization", "Bearer "+secAdminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from /v1/security/alerts/test, got %d: %s", rec.Code, rec.Body.String())
	}

	var testResp map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &testResp)
	if testResp["status"] != "test_completed" {
		t.Errorf("Expected status 'test_completed', got %v", testResp["status"])
	}
	if fmt.Sprintf("%v", testResp["webhook_url"]) != saved.WebhookURL {
		t.Errorf("Expected matching webhook_url in test response")
	}
}
