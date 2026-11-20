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

func TestEnvironment_Lifecycle_CreateUpdateDelete(t *testing.T) {
	server, _, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, err := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Create staging environment
	createPayload := []byte(fmt.Sprintf(`{
		"organization_id": "%s",
		"name": "staging",
		"trust_domain": "staging.acme.securemesh",
		"description": "Pre-production staging cluster"
	}`, orgID))

	req := httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(createPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for environment, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var createdEnv models.Environment
	if err := json.Unmarshal(rec.Body.Bytes(), &createdEnv); err != nil {
		t.Fatalf("Failed to parse created environment: %v", err)
	}
	if createdEnv.Name != "staging" || createdEnv.TrustDomain != "staging.acme.securemesh" {
		t.Fatalf("Unexpected environment attributes: %+v", createdEnv)
	}

	// 2. List environments
	req = httptest.NewRequest(http.MethodGet, "/v1/environments", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from list environments, got %d", rec.Code)
	}

	var envs []*models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &envs)
	if len(envs) != 2 {
		t.Fatalf("Expected 2 environments (prod + staging), got %d", len(envs))
	}

	// 3. Update staging environment name and description
	updatePayload := []byte(`{
		"name": "staging-us-east",
		"description": "Updated staging cluster in us-east-1"
	}`)
	req = httptest.NewRequest(http.MethodPut, "/v1/environments/"+createdEnv.ID, bytes.NewReader(updatePayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from update environment, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var updatedEnv models.Environment
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedEnv)
	if updatedEnv.Name != "staging-us-east" || updatedEnv.Description != "Updated staging cluster in us-east-1" {
		t.Fatalf("Unexpected updated environment: %+v", updatedEnv)
	}

	// 4. Attempting to tamper with trust_domain must be rejected
	tamperPayload := []byte(`{
		"name": "staging-us-east",
		"trust_domain": "malicious.hacked.domain"
	}`)
	req = httptest.NewRequest(http.MethodPut, "/v1/environments/"+createdEnv.ID, bytes.NewReader(tamperPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for trust domain tampering, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 5. Delete staging environment
	req = httptest.NewRequest(http.MethodDelete, "/v1/environments/"+createdEnv.ID, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("Expected 204 No Content for delete environment, got %d", rec.Code)
	}

	// Verify it was removed
	req = httptest.NewRequest(http.MethodGet, "/v1/environments/"+createdEnv.ID, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("Expected 404 Not Found after environment deletion, got %d", rec.Code)
	}
}

func TestEnvironment_TrustDomainValidation(t *testing.T) {
	server, _, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, _ := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)

	invalidDomains := []string{
		"PROD.ACME.COM",       // Uppercase forbidden
		"staging acme mesh",   // Spaces forbidden
		"local",               // No dot
		"-leading-dash.mesh",  // Leading dash
		"trailing-dash-.mesh", // Trailing dash
	}

	for _, badDomain := range invalidDomains {
		payload := []byte(fmt.Sprintf(`{
			"organization_id": "%s",
			"name": "env-%s",
			"trust_domain": "%s"
		}`, orgID, "bad", badDomain))

		req := httptest.NewRequest(http.MethodPost, "/v1/environments", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 Bad Request for invalid trust domain '%s', got %d", badDomain, rec.Code)
		}
	}
}

func TestEnvironment_WorkloadTrustDomainIsolation(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, _ := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)

	// Create QA environment with distinct trust domain
	qaEnv := &models.Environment{
		ID:             "env-qa-1",
		OrganizationID: orgID,
		Name:           "qa",
		TrustDomain:    "qa.acme.securemesh",
		Description:    "QA Test Environment",
	}
	_ = store.CreateEnvironment(context.Background(), qaEnv)

	// 1. Try to register workload with MISMATCHED trust domain (prod trust domain in QA env)
	mismatchedPayload := []byte(`{
		"environment_id": "env-qa-1",
		"name": "order-service",
		"spiffe_id": "spiffe://prod.acme.securemesh/ns/qa/sa/order-service"
	}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(mismatchedPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for trust domain mismatch, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 2. Register workload with MATCHING trust domain (qa.acme.securemesh)
	matchingPayload := []byte(`{
		"environment_id": "env-qa-1",
		"name": "order-service",
		"spiffe_id": "spiffe://qa.acme.securemesh/ns/qa/sa/order-service"
	}`)
	req = httptest.NewRequest(http.MethodPost, "/v1/workloads", bytes.NewReader(matchingPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for matching trust domain, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestEnvironment_DeleteProtections(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, _ := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)

	// 1. Attempting to delete the sole remaining environment (env-prod-1) must be rejected
	req := httptest.NewRequest(http.MethodDelete, "/v1/environments/env-prod-1", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request when deleting sole environment, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 2. Add second environment
	devEnv := &models.Environment{
		ID:             "env-dev-1",
		OrganizationID: orgID,
		Name:           "development",
		TrustDomain:    "dev.acme.securemesh",
	}
	_ = store.CreateEnvironment(context.Background(), devEnv)

	// Register a workload in dev
	_ = store.CreateWorkload(context.Background(), &models.Workload{
		ID:             "wld-dev-1",
		OrganizationID: orgID,
		EnvironmentID:  devEnv.ID,
		Name:           "dev-service",
		SPIFFEID:       "spiffe://dev.acme.securemesh/ns/dev/sa/dev-service",
		Status:         "active",
	})

	// 3. Attempting to delete dev without force should return 409 Conflict (contains active workloads)
	req = httptest.NewRequest(http.MethodDelete, "/v1/environments/env-dev-1", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict when deleting environment with workloads without force, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 4. Deleting with force=true should succeed
	req = httptest.NewRequest(http.MethodDelete, "/v1/environments/env-dev-1?force=true", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("Expected 204 No Content when deleting with force=true, got %d", rec.Code)
	}
}
