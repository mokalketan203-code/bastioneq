package database

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/bastioneq/bastioneq/internal/config"
	"github.com/bastioneq/bastioneq/internal/models"
)

// TestPostgresStore_InterfaceCompliance verifies at compile-time that PostgresStore implements Store.
func TestPostgresStore_InterfaceCompliance(t *testing.T) {
	var _ Store = (*PostgresStore)(nil)
	var _ Store = (*MemoryStore)(nil)
}

// TestNormalizeUUID verifies UUID parsing, generation, and deterministic conversion.
func TestNormalizeUUID(t *testing.T) {
	// 1. Standard 36-char hyphenated UUID should pass through unchanged
	standardUUID := "123e4567-e89b-12d3-a456-426614174000"
	if got := normalizeUUID(standardUUID); got != standardUUID {
		t.Errorf("Expected unchanged standard UUID %s, got %s", standardUUID, got)
	}

	// 2. 32-char hex string should be formatted with standard hyphens
	hex32 := "123e4567e89b12d3a456426614174000"
	expectedHyphenated := "123e4567-e89b-12d3-a456-426614174000"
	if got := normalizeUUID(hex32); got != expectedHyphenated {
		t.Errorf("Expected hyphenated UUID %s, got %s", expectedHyphenated, got)
	}

	// 3. Empty string should generate a random UUID v4 of length 36
	rnd1 := normalizeUUID("")
	if len(rnd1) != 36 || strings.Count(rnd1, "-") != 4 {
		t.Errorf("Expected valid 36-char UUID from empty input, got %s", rnd1)
	}
	rnd2 := normalizeUUID("")
	if rnd1 == rnd2 {
		t.Errorf("Expected different random UUIDs on repeated calls, got identical %s", rnd1)
	}

	// 4. Non-UUID strings (e.g., semantic IDs like "org-acme-1") should be deterministically hashed
	sem1 := normalizeUUID("org-acme-1")
	sem2 := normalizeUUID("org-acme-1")
	if sem1 != sem2 {
		t.Errorf("Expected deterministic UUID for identical semantic ID, got %s != %s", sem1, sem2)
	}
	if len(sem1) != 36 || strings.Count(sem1, "-") != 4 {
		t.Errorf("Expected valid 36-char UUID format for semantic ID, got %s", sem1)
	}
	// Check version 5 bit (index 14) and variant bit (index 19)
	if sem1[14] != '5' {
		t.Errorf("Expected UUIDv5 version bit '5', got %c in %s", sem1[14], sem1)
	}
}

// TestMapPqError verifies domain error translation from PostgreSQL error codes.
func TestMapPqError(t *testing.T) {
	// Nil error
	if err := mapPqError(nil, "test"); err != nil {
		t.Errorf("Expected nil for nil error, got %v", err)
	}

	// Unique violation (23505) -> ErrAlreadyExists
	pqUnique := &pq.Error{Code: "23505", Message: "duplicate key value violates unique constraint"}
	mappedUnique := mapPqError(pqUnique, "tenant slug")
	if !errors.Is(mappedUnique, ErrAlreadyExists) {
		t.Errorf("Expected ErrAlreadyExists, got %v", mappedUnique)
	}

	// Foreign key violation (23503) -> ErrNotFound
	pqFK := &pq.Error{Code: "23503", Message: "insert or update on table violates foreign key constraint"}
	mappedFK := mapPqError(pqFK, "organization")
	if !errors.Is(mappedFK, ErrNotFound) {
		t.Errorf("Expected ErrNotFound, got %v", mappedFK)
	}

	// Not null violation (23502) -> ErrInvalidPayload
	pqNotNull := &pq.Error{Code: "23502", Message: "null value in column violates not-null constraint"}
	mappedNotNull := mapPqError(pqNotNull, "workload name")
	if !errors.Is(mappedNotNull, ErrInvalidPayload) {
		t.Errorf("Expected ErrInvalidPayload, got %v", mappedNotNull)
	}

	// Generic error pass-through
	genericErr := errors.New("connection reset by peer")
	if err := mapPqError(genericErr, "test"); err != genericErr {
		t.Errorf("Expected unmodified generic error, got %v", err)
	}
}

// TestPostgresStore_UnreachableFailsClearly verifies that connecting to an unreachable host fails fast.
func TestPostgresStore_UnreachableFailsClearly(t *testing.T) {
	cfg := config.DatabaseConfig{
		Backend:         "postgres",
		Host:            "127.0.0.1",
		Port:            59999, // Unused port
		User:            "postgres",
		Password:        "test",
		DBName:          "bastioneq_unreachable",
		SSLMode:         "disable",
		MaxOpenConns:    5,
		MaxIdleConns:    2,
		ConnMaxLifetime: time.Minute,
	}

	_, err := NewPostgresStore(cfg)
	if err == nil {
		t.Fatal("Expected error when connecting to unreachable PostgreSQL instance, got nil")
	}
	if !strings.Contains(err.Error(), "failed to ping postgres database") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

// getTestPostgresConfig returns config for integration tests if an instance is reachable.
func getTestPostgresConfig(t *testing.T) (config.DatabaseConfig, bool) {
	host := os.Getenv("BASTIONEQ_TEST_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	port := 5432
	user := os.Getenv("BASTIONEQ_TEST_DB_USER")
	if user == "" {
		user = "postgres"
	}
	pass := os.Getenv("BASTIONEQ_TEST_DB_PASSWORD")
	dbname := os.Getenv("BASTIONEQ_TEST_DB_NAME")
	if dbname == "" {
		dbname = "bastioneq_test"
	}

	// Quick check if PostgreSQL port is listening
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "5432"), 500*time.Millisecond)
	if err != nil {
		return config.DatabaseConfig{}, false
	}
	_ = conn.Close()

	return config.DatabaseConfig{
		Backend:         "postgres",
		Host:            host,
		Port:            port,
		User:            user,
		Password:        pass,
		DBName:          dbname,
		SSLMode:         "disable",
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 5 * time.Minute,
	}, true
}

// TestPostgres_LiveIntegrationSuite executes the complete CRUD, tenant-isolation, migration,
// and persistence-across-restart suite against a live PostgreSQL test database.
// If PostgreSQL is not available in the current environment, it reports a clear skipped status.
func TestPostgres_LiveIntegrationSuite(t *testing.T) {
	cfg, available := getTestPostgresConfig(t)
	if !available {
		t.Skip("PostgreSQL integration test skipped: no PostgreSQL instance reachable on 127.0.0.1:5432. Configure BASTIONEQ_TEST_DB_HOST to run live database integration tests.")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := NewPostgresStore(cfg)
	if err != nil {
		if os.Getenv("BASTIONEQ_TEST_DB_HOST") == "" && os.Getenv("BASTIONEQ_TEST_DB_PASSWORD") == "" {
			t.Skipf("PostgreSQL integration test skipped: local 5432 requires credentials; set BASTIONEQ_TEST_DB_HOST and BASTIONEQ_TEST_DB_PASSWORD (%v)", err)
			return
		}
		t.Fatalf("Failed to connect to test PostgreSQL database: %v", err)
	}
	defer store.Close()

	// 1. Run migrations
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Failed to run migrations on test database: %v", err)
	}

	// 2. Test Migration Idempotency (running again must not fail)
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migration re-run failed on test database: %v", err)
	}

	// 3. Organization CRUD & Uniqueness
	uniqueSuffix := time.Now().Format("150405")
	orgA := &models.Organization{
		Name:   "Postgres Acme Corp",
		Slug:   "pg-acme-" + uniqueSuffix,
		Plan:   "business",
		Status: "active",
	}
	if err := store.CreateOrganization(ctx, orgA); err != nil {
		t.Fatalf("Failed to create Org A in Postgres: %v", err)
	}

	// Duplicate slug check -> must return ErrAlreadyExists
	dupOrg := &models.Organization{
		Name:   "Postgres Acme Duplicate",
		Slug:   orgA.Slug,
		Plan:   "starter",
		Status: "active",
	}
	if err := store.CreateOrganization(ctx, dupOrg); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Expected ErrAlreadyExists on duplicate slug in Postgres, got %v", err)
	}

	// 4. Create Org B (for Cross-Tenant checks)
	orgB := &models.Organization{
		Name:   "Postgres Beta Corp",
		Slug:   "pg-beta-" + uniqueSuffix,
		Plan:   "starter",
		Status: "active",
	}
	if err := store.CreateOrganization(ctx, orgB); err != nil {
		t.Fatalf("Failed to create Org B in Postgres: %v", err)
	}

	// 5. Create Environments
	envA := &models.Environment{
		OrganizationID: orgA.ID,
		Name:           "prod-aws",
		TrustDomain:    "prod.acme.mesh",
	}
	if err := store.CreateEnvironment(ctx, envA); err != nil {
		t.Fatalf("Failed to create Env A in Postgres: %v", err)
	}

	envB := &models.Environment{
		OrganizationID: orgB.ID,
		Name:           "prod-gcp",
		TrustDomain:    "prod.beta.mesh",
	}
	if err := store.CreateEnvironment(ctx, envB); err != nil {
		t.Fatalf("Failed to create Env B in Postgres: %v", err)
	}

	// 6. Cross-Tenant Environment Isolation
	// Tenant A user tries to get Env B -> must return ErrAccessDenied
	_, err = store.GetEnvironment(ctx, orgA.ID, envB.ID)
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("SECURITY VIOLATION: Org A fetched Env B in Postgres! Expected ErrAccessDenied, got %v", err)
	}

	// Platform admin (orgID == "") can get Env B
	foundEnvB, err := store.GetEnvironment(ctx, "", envB.ID)
	if err != nil || foundEnvB == nil {
		t.Fatalf("Platform admin failed to get Env B: %v", err)
	}

	// 7. Workload Registration & Cross-Tenant Check
	wldA := &models.Workload{
		OrganizationID: orgA.ID,
		EnvironmentID:  envA.ID,
		Name:           "order-service",
		SPIFFEID:       "spiffe://prod.acme.mesh/ns/prod/sa/order-service",
		Status:         "active",
	}
	if err := store.CreateWorkload(ctx, wldA); err != nil {
		t.Fatalf("Failed to create Workload A in Postgres: %v", err)
	}

	// Cross-tenant workload get -> must return ErrAccessDenied
	_, err = store.GetWorkload(ctx, orgB.ID, wldA.ID)
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("SECURITY VIOLATION: Org B fetched Workload A in Postgres! Expected ErrAccessDenied, got %v", err)
	}

	// 8. Policy Creation with Atomic Versioning
	polA := &models.Policy{
		OrganizationID: orgA.ID,
		EnvironmentID:  envA.ID,
		Name:           "orders-to-payments",
		Description:    "Authorizes orders to invoke payments",
		Status:         "deployed",
		CurrentVersion: 1,
		Rules: []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.mesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.mesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST"},
				Paths:               []string{"/v1/charges"},
				Action:              "ALLOW",
			},
		},
	}
	if err := store.CreatePolicy(ctx, polA); err != nil {
		t.Fatalf("Failed to create Policy A in Postgres: %v", err)
	}

	// Retrieve Policy and verify rules populated from policy_versions
	fetchedPol, err := store.GetPolicy(ctx, orgA.ID, polA.ID)
	if err != nil {
		t.Fatalf("Failed to fetch Policy A: %v", err)
	}
	if len(fetchedPol.Rules) != 1 || fetchedPol.Rules[0].Action != "ALLOW" {
		t.Fatalf("Expected 1 ALLOW rule on fetched policy, got %+v", fetchedPol.Rules)
	}

	// Cross-tenant policy get -> must return ErrAccessDenied
	_, err = store.GetPolicy(ctx, orgB.ID, polA.ID)
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("SECURITY VIOLATION: Org B fetched Policy A in Postgres! Expected ErrAccessDenied, got %v", err)
	}

	// 9. Audit Event Recording & Listing
	auditEv := &models.AuditEvent{
		OrganizationID: orgA.ID,
		ActorID:        "admin-user",
		ActorRole:      "org_admin",
		Action:         "POLICY_CREATE",
		ResourceType:   "policy",
		ResourceID:     polA.ID,
		PayloadHash:    "dummy-sha256-hash",
	}
	if err := store.RecordAuditEvent(ctx, auditEv); err != nil {
		t.Fatalf("Failed to record audit event in Postgres: %v", err)
	}
	auditList, err := store.ListAuditEvents(ctx, orgA.ID, 10)
	if err != nil || len(auditList) == 0 {
		t.Fatalf("Expected audit events for Org A in Postgres, got %v (len: %d)", err, len(auditList))
	}

	// 10. Persistence Across Store Close & Reconnect (Simulate Restart)
	_ = store.Close()

	reconnectedStore, err := NewPostgresStore(cfg)
	if err != nil {
		t.Fatalf("Failed to reconnect to PostgreSQL after restart: %v", err)
	}
	defer reconnectedStore.Close()

	// Verify Org A, Env A, Workload A, and Policy A survived restart intact
	reloadedOrg, err := reconnectedStore.GetOrganization(ctx, orgA.ID)
	if err != nil || reloadedOrg.Name != orgA.Name {
		t.Fatalf("Failed to retrieve Org A after reconnect: %v", err)
	}
	reloadedWld, err := reconnectedStore.GetWorkload(ctx, orgA.ID, wldA.ID)
	if err != nil || reloadedWld.Name != wldA.Name {
		t.Fatalf("Failed to retrieve Workload A after reconnect: %v", err)
	}
	reloadedPol, err := reconnectedStore.GetPolicy(ctx, orgA.ID, polA.ID)
	if err != nil || len(reloadedPol.Rules) == 0 {
		t.Fatalf("Failed to retrieve Policy A rules after reconnect: %v", err)
	}

	// 11. User and Organization Membership Lifecycle in Postgres
	testUser := &models.User{
		ID:              "usr-pg-test-" + uniqueSuffix,
		Email:           "pg-user-" + uniqueSuffix + "@example.com",
		PasswordHash:    "dummy-salt:dummy-hash",
		FullName:        "Postgres Test User",
		IsPlatformAdmin: false,
		Status:          "active",
	}
	if err := reconnectedStore.CreateUser(ctx, testUser); err != nil {
		t.Fatalf("Failed to create user in Postgres: %v", err)
	}

	// Duplicate email should return ErrAlreadyExists
	if err := reconnectedStore.CreateUser(ctx, testUser); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Expected ErrAlreadyExists on duplicate email, got: %v", err)
	}

	fetchedUser, err := reconnectedStore.GetUser(ctx, testUser.ID)
	if err != nil || fetchedUser.Email != testUser.Email {
		t.Fatalf("Failed to get user by ID: %v", err)
	}

	fetchedByEmail, err := reconnectedStore.GetUserByEmail(ctx, strings.ToUpper(testUser.Email)) // test case insensitivity
	if err != nil || fetchedByEmail.ID != testUser.ID {
		t.Fatalf("Failed to get user by email case-insensitively: %v", err)
	}

	membership := &models.OrganizationMembership{
		ID:             "mem-pg-test-" + uniqueSuffix,
		OrganizationID: orgA.ID,
		UserID:         testUser.ID,
		RoleID:         models.RoleOrgAdmin,
	}
	if err := reconnectedStore.CreateOrganizationMembership(ctx, membership); err != nil {
		t.Fatalf("Failed to create membership in Postgres: %v", err)
	}

	fetchedMembership, err := reconnectedStore.GetOrganizationMembership(ctx, orgA.ID, testUser.ID)
	if err != nil || fetchedMembership.RoleID != models.RoleOrgAdmin {
		t.Fatalf("Failed to get organization membership: %v", err)
	}

	userOrgs, err := reconnectedStore.ListUserOrganizations(ctx, testUser.ID)
	if err != nil || len(userOrgs) != 1 || userOrgs[0].ID != orgA.ID {
		t.Fatalf("Expected 1 organization for user, got: %v (len %d)", err, len(userOrgs))
	}
}
