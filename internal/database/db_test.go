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

func TestMemoryStore_UserAndMembershipLifecycle(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	// Verify seeded demo admin
	admin, err := store.GetUserByEmail(ctx, "ADMIN@ACME.COM")
	if err != nil || admin == nil {
		t.Fatalf("Expected seeded demo admin user, got: %v", err)
	}
	if admin.Email != "admin@acme.com" || !admin.IsPlatformAdmin {
		t.Errorf("Unexpected admin fields: %+v", admin)
	}

	mem, err := store.GetOrganizationMembership(ctx, "org-acme-1", admin.ID)
	if err != nil || mem == nil {
		t.Fatalf("Expected seeded admin membership in org-acme-1, got: %v", err)
	}
	if mem.RoleID != models.RoleOrgAdmin {
		t.Errorf("Expected RoleOrgAdmin, got: %s", mem.RoleID)
	}

	adminOrgs, err := store.ListUserOrganizations(ctx, admin.ID)
	if err != nil || len(adminOrgs) != 1 {
		t.Fatalf("Expected 1 org for admin, got %d (err: %v)", len(adminOrgs), err)
	}

	// Create new user
	newUser := &models.User{
		ID:           "usr-alice-1",
		Email:        "alice@example.com",
		PasswordHash: "salt:hash",
		FullName:     "Alice Smith",
		Status:       "active",
	}
	if err := store.CreateUser(ctx, newUser); err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	// Duplicate email rejection
	dupUser := &models.User{
		ID:           "usr-alice-2",
		Email:        "ALICE@EXAMPLE.COM",
		PasswordHash: "salt:hash",
		FullName:     "Alice Duplicate",
	}
	if err := store.CreateUser(ctx, dupUser); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("Expected ErrAlreadyExists on duplicate email, got: %v", err)
	}

	// Membership lifecycle
	newMem := &models.OrganizationMembership{
		ID:             "mem-alice-1",
		OrganizationID: "org-acme-1",
		UserID:         newUser.ID,
		RoleID:         models.RoleSecurityAdmin,
	}
	if err := store.CreateOrganizationMembership(ctx, newMem); err != nil {
		t.Fatalf("Failed to create membership: %v", err)
	}

	// Duplicate membership rejection
	if err := store.CreateOrganizationMembership(ctx, newMem); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("Expected ErrAlreadyExists on duplicate membership, got: %v", err)
	}

	fetchedMem, err := store.GetOrganizationMembership(ctx, "org-acme-1", newUser.ID)
	if err != nil || fetchedMem.RoleID != models.RoleSecurityAdmin {
		t.Errorf("Failed to retrieve user membership: %v", err)
	}

	userOrgs, err := store.ListUserOrganizations(ctx, newUser.ID)
	if err != nil || len(userOrgs) != 1 || userOrgs[0].ID != "org-acme-1" {
		t.Errorf("Expected 1 organization for new user, got %+v", userOrgs)
	}
}

func TestMemoryStore_MembersAndInvitations(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	// 1. Check seeded members
	members, err := store.ListOrganizationMembers(ctx, "org-acme-1")
	if err != nil || len(members) != 1 {
		t.Fatalf("Expected 1 seeded member in org-acme-1, got %d, err: %v", len(members), err)
	}
	if members[0].Email != "admin@acme.com" || members[0].RoleID != models.RoleOrgAdmin {
		t.Errorf("Unexpected member details: %+v", members[0])
	}

	// 2. Add second member
	bob := &models.User{
		ID:           "usr-bob-1",
		Email:        "bob@acme.com",
		PasswordHash: "salt:hash",
		FullName:     "Bob Security",
		Status:       "active",
	}
	if err := store.CreateUser(ctx, bob); err != nil {
		t.Fatalf("Failed to create user bob: %v", err)
	}
	memBob := &models.OrganizationMembership{
		ID:             "mem-bob-1",
		OrganizationID: "org-acme-1",
		UserID:         bob.ID,
		RoleID:         models.RoleSecurityAdmin,
	}
	if err := store.CreateOrganizationMembership(ctx, memBob); err != nil {
		t.Fatalf("Failed to add bob to org: %v", err)
	}

	membersAfter, err := store.ListOrganizationMembers(ctx, "org-acme-1")
	if err != nil || len(membersAfter) != 2 {
		t.Fatalf("Expected 2 members in org-acme-1, got %d, err: %v", len(membersAfter), err)
	}

	// 3. Update member role
	if err := store.UpdateOrganizationMembershipRole(ctx, "org-acme-1", bob.ID, models.RolePolicyApprover); err != nil {
		t.Fatalf("Failed to update bob's role: %v", err)
	}
	updatedMem, err := store.GetOrganizationMembership(ctx, "org-acme-1", bob.ID)
	if err != nil || updatedMem.RoleID != models.RolePolicyApprover {
		t.Errorf("Expected role policy_approver, got %+v", updatedMem)
	}

	// 4. Invitation Lifecycle
	now := time.Now().UTC()
	inv := &models.Invitation{
		ID:             "inv-1",
		OrganizationID: "org-acme-1",
		Email:          "carol@partner.com",
		RoleID:         models.RoleAuditor,
		Token:          "secure-crypto-token-12345",
		InvitedBy:      "usr-admin-1",
		Status:         "pending",
		ExpiresAt:      now.Add(48 * time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := store.CreateInvitation(ctx, inv); err != nil {
		t.Fatalf("Failed to create invitation: %v", err)
	}

	// Duplicate token rejection
	if err := store.CreateInvitation(ctx, inv); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("Expected ErrAlreadyExists on duplicate invitation, got: %v", err)
	}

	// Fetch by token
	fetchedByToken, err := store.GetInvitationByToken(ctx, "secure-crypto-token-12345")
	if err != nil || fetchedByToken.Email != "carol@partner.com" {
		t.Fatalf("Failed to get invitation by token: %v", err)
	}

	// List invitations
	invList, err := store.ListOrganizationInvitations(ctx, "org-acme-1")
	if err != nil || len(invList) != 1 {
		t.Fatalf("Expected 1 pending invitation, got %d, err: %v", len(invList), err)
	}

	// Update invitation status
	fetchedByToken.Status = "accepted"
	if err := store.UpdateInvitation(ctx, fetchedByToken); err != nil {
		t.Fatalf("Failed to update invitation: %v", err)
	}

	afterUpdate, err := store.GetInvitation(ctx, "org-acme-1", "inv-1")
	if err != nil || afterUpdate.Status != "accepted" {
		t.Errorf("Expected invitation status accepted, got %+v", afterUpdate)
	}

	// 5. Delete member
	if err := store.DeleteOrganizationMembership(ctx, "org-acme-1", bob.ID); err != nil {
		t.Fatalf("Failed to delete bob's membership: %v", err)
	}
	membersFinal, _ := store.ListOrganizationMembers(ctx, "org-acme-1")
	if len(membersFinal) != 1 {
		t.Errorf("Expected 1 member after bob deleted, got %d", len(membersFinal))
	}
}
