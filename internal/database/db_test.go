package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/models"
)

func TestMemoryStore_SeedDefaultsIdempotency(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	// Initial check on seeded defaults
	org, err := store.GetOrganization(ctx, "org-acme-1")
	if err != nil || org == nil {
		t.Fatalf("Expected default org to be seeded, got err: %v", err)
	}

	workloads, err := store.ListWorkloads(ctx, "org-acme-1", "env-prod-1")
	if err != nil || len(workloads) != 2 {
		t.Fatalf("Expected 2 seeded workloads, got %d, err: %v", len(workloads), err)
	}

	policies, err := store.ListPolicies(ctx, "org-acme-1", "env-prod-1")
	if err != nil || len(policies) != 1 {
		t.Fatalf("Expected 1 seeded policy, got %d, err: %v", len(policies), err)
	}

	secEvents, err := store.ListSecurityEvents(ctx, "org-acme-1", "env-prod-1", 100)
	if err != nil || len(secEvents) != 1 {
		t.Fatalf("Expected 1 seeded security event, got %d, err: %v", len(secEvents), err)
	}

	auditEvents, err := store.ListAuditEvents(ctx, "org-acme-1", 100)
	if err != nil || len(auditEvents) != 1 {
		t.Fatalf("Expected 1 seeded audit event, got %d, err: %v", len(auditEvents), err)
	}

	// Call SeedDefaults a second and third time to verify determinism and idempotency
	store.SeedDefaults()
	store.SeedDefaults()

	// Assert that counts have NOT doubled or changed
	workloadsAfter, _ := store.ListWorkloads(ctx, "org-acme-1", "env-prod-1")
	if len(workloadsAfter) != 2 {
		t.Errorf("Expected exactly 2 workloads after repeated seeding, got %d", len(workloadsAfter))
	}

	policiesAfter, _ := store.ListPolicies(ctx, "org-acme-1", "env-prod-1")
	if len(policiesAfter) != 1 {
		t.Errorf("Expected exactly 1 policy after repeated seeding, got %d", len(policiesAfter))
	}

	secEventsAfter, _ := store.ListSecurityEvents(ctx, "org-acme-1", "env-prod-1", 100)
	if len(secEventsAfter) != 1 {
		t.Errorf("Expected exactly 1 security event after repeated seeding, got %d", len(secEventsAfter))
	}

	auditEventsAfter, _ := store.ListAuditEvents(ctx, "org-acme-1", 100)
	if len(auditEventsAfter) != 1 {
		t.Errorf("Expected exactly 1 audit event after repeated seeding, got %d", len(auditEventsAfter))
	}
}

func TestMemoryStore_CrossTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	// Tenant A: seeded org-acme-1
	// Tenant B: create beta-corp
	now := time.Now().UTC()
	orgB := &models.Organization{
		ID:        "org-beta-2",
		Name:      "Beta Corp",
		Slug:      "beta-corp",
		Plan:      "starter",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := store.CreateOrganization(ctx, orgB); err != nil {
		t.Fatalf("Failed to create Org B: %v", err)
	}

	envB := &models.Environment{
		ID:             "env-beta-dev",
		OrganizationID: orgB.ID,
		Name:           "beta-dev",
		TrustDomain:    "dev.beta.securemesh",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := store.CreateEnvironment(ctx, envB); err != nil {
		t.Fatalf("Failed to create Env B: %v", err)
	}

	workloadB := &models.Workload{
		ID:             "wld-beta-auth",
		OrganizationID: orgB.ID,
		EnvironmentID:  envB.ID,
		Name:           "auth-service",
		SPIFFEID:       "spiffe://dev.beta.securemesh/ns/dev/sa/auth-service",
		Status:         "active",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := store.CreateWorkload(ctx, workloadB); err != nil {
		t.Fatalf("Failed to create Workload B: %v", err)
	}

	// 1. Cross-tenant check: Org A user tries to get Env B
	_, err := store.GetEnvironment(ctx, "org-acme-1", envB.ID)
	if err != ErrAccessDenied {
		t.Errorf("Expected ErrAccessDenied when Org A accesses Env B, got %v", err)
	}

	// 2. Cross-tenant check: Org A user tries to get Workload B
	_, err = store.GetWorkload(ctx, "org-acme-1", workloadB.ID)
	if err != ErrAccessDenied {
		t.Errorf("Expected ErrAccessDenied when Org A accesses Workload B, got %v", err)
	}

	// 3. Platform admin check (orgID == "") can access Env B
	foundEnv, err := store.GetEnvironment(ctx, "", envB.ID)
	if err != nil || foundEnv == nil {
		t.Errorf("Expected platform admin to access Env B, got %v", err)
	}

	// 4. Duplicate slug check
	dupOrg := &models.Organization{
		ID:        "org-dup-3",
		Name:      "Duplicate",
		Slug:      "beta-corp", // same slug as orgB
		Plan:      "starter",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := store.CreateOrganization(ctx, dupOrg); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("Expected ErrAlreadyExists for duplicate slug, got %v", err)
	}
}

func TestMemoryStore_PingAndHealth(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	if err := store.Ping(ctx); err != nil {
		t.Errorf("Expected store to ping healthy, got %v", err)
	}

	store.SetHealthy(false)
	if err := store.Ping(ctx); err == nil {
		t.Errorf("Expected ping to fail when store is marked unhealthy")
	}
}
