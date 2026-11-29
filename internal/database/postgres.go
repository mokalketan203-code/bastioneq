package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/models"
)

// PostgresStore implements the Store interface using PostgreSQL with parameterized queries,
// connection pooling, strict tenant isolation, and atomic multi-step transactions.
type PostgresStore struct {
	db  *sql.DB
	cfg config.DatabaseConfig
}

// NewPostgresStore creates, configures, and verifies a PostgreSQL connection pool.
func NewPostgresStore(cfg config.DatabaseConfig) (*PostgresStore, error) {
	dsn := cfg.DSN()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database connection: %w", err)
	}

	// Configure connection pool limits
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 10
	}
	connMaxLifetime := cfg.ConnMaxLifetime
	if connMaxLifetime <= 0 {
		connMaxLifetime = 5 * time.Minute
	}

	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(connMaxLifetime)

	// Verify database connectivity with deadline
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping postgres database: %w", err)
	}

	return &PostgresStore{
		db:  db,
		cfg: cfg,
	}, nil
}

// NewPostgresStoreFromDB creates a PostgresStore wrapping an existing *sql.DB (useful for testing with mocks or shared pools).
func NewPostgresStoreFromDB(db *sql.DB, cfg config.DatabaseConfig) *PostgresStore {
	return &PostgresStore{
		db:  db,
		cfg: cfg,
	}
}

// Ping verifies database liveness and readiness.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Close gracefully terminates the connection pool.
func (s *PostgresStore) Close() error {
	return s.db.Close()
}

// DB returns the underlying sql.DB instance for integration testing and transactions.
func (s *PostgresStore) DB() *sql.DB {
	return s.db
}

// Migrate executes all pending schema migrations in versioned order.
func (s *PostgresStore) Migrate(ctx context.Context) error {
	// Create schema migrations table if not exists
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
	`)
	if err != nil {
		return fmt.Errorf("failed to create schema_migrations table: %w", err)
	}

	migrations := []struct {
		version int
		ddl     string
	}{
		{
			version: 1,
			ddl: `
				CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
				CREATE EXTENSION IF NOT EXISTS "pgcrypto";

				CREATE TABLE IF NOT EXISTS organizations (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					name VARCHAR(255) NOT NULL,
					slug VARCHAR(100) NOT NULL UNIQUE,
					plan VARCHAR(50) NOT NULL DEFAULT 'starter',
					status VARCHAR(50) NOT NULL DEFAULT 'active',
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
				);

				CREATE TABLE IF NOT EXISTS environments (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					name VARCHAR(100) NOT NULL,
					trust_domain VARCHAR(255) NOT NULL,
					description TEXT,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					UNIQUE (organization_id, name)
				);
				CREATE INDEX IF NOT EXISTS idx_environments_org ON environments(organization_id);

				CREATE TABLE IF NOT EXISTS workloads (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
					name VARCHAR(100) NOT NULL,
					spiffe_id VARCHAR(255) NOT NULL,
					status VARCHAR(50) NOT NULL DEFAULT 'active',
					active_config_version VARCHAR(50),
					last_heartbeat TIMESTAMPTZ,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					UNIQUE (environment_id, name)
				);
				CREATE INDEX IF NOT EXISTS idx_workloads_env ON workloads(environment_id);
				CREATE INDEX IF NOT EXISTS idx_workloads_spiffe ON workloads(spiffe_id);

				CREATE TABLE IF NOT EXISTS policies (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
					name VARCHAR(100) NOT NULL,
					description TEXT,
					status VARCHAR(50) NOT NULL DEFAULT 'draft',
					current_version INT NOT NULL DEFAULT 1,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					UNIQUE (environment_id, name)
				);
				CREATE INDEX IF NOT EXISTS idx_policies_org_env ON policies(organization_id, environment_id);

				CREATE TABLE IF NOT EXISTS policy_versions (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
					version INT NOT NULL,
					rules JSONB NOT NULL,
					compiled_hash VARCHAR(64) NOT NULL,
					compiled_xds JSONB,
					created_by UUID,
					change_summary TEXT,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					UNIQUE (policy_id, version)
				);
				CREATE INDEX IF NOT EXISTS idx_policy_versions_policy ON policy_versions(policy_id);

				CREATE TABLE IF NOT EXISTS policy_deployments (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
					policy_version INT NOT NULL,
					status VARCHAR(50) NOT NULL DEFAULT 'in_progress',
					deployed_by UUID,
					rollback_version INT,
					deployed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					completed_at TIMESTAMPTZ
				);
				CREATE INDEX IF NOT EXISTS idx_policy_deployments_org ON policy_deployments(organization_id);

				CREATE TABLE IF NOT EXISTS audit_events (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
					timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					actor_id VARCHAR(100) NOT NULL,
					actor_role VARCHAR(50) NOT NULL,
					action VARCHAR(100) NOT NULL,
					resource_type VARCHAR(100) NOT NULL,
					resource_id VARCHAR(100) NOT NULL,
					ip_address VARCHAR(45),
					payload JSONB,
					payload_hash VARCHAR(64) NOT NULL
				);
				CREATE INDEX IF NOT EXISTS idx_audit_events_org_time ON audit_events(organization_id, timestamp DESC);
			`,
		},
		{
			version: 2,
			ddl: `
				CREATE TABLE IF NOT EXISTS security_events (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					environment_id UUID REFERENCES environments(id) ON DELETE CASCADE,
					source_identity VARCHAR(255) NOT NULL,
					destination_identity VARCHAR(255) NOT NULL,
					protocol VARCHAR(50) NOT NULL,
					method VARCHAR(20),
					path TEXT,
					decision VARCHAR(50) NOT NULL,
					severity VARCHAR(20) NOT NULL DEFAULT 'INFO',
					policy_id UUID REFERENCES policies(id) ON DELETE SET NULL,
					policy_version INT,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
				);
				CREATE INDEX IF NOT EXISTS idx_security_events_org_env_time ON security_events(organization_id, environment_id, timestamp DESC);
			`,
		},
		{
			version: 3,
			ddl: `
				CREATE TABLE IF NOT EXISTS users (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					email VARCHAR(255) NOT NULL UNIQUE,
					password_hash VARCHAR(255) NOT NULL,
					full_name VARCHAR(255) NOT NULL,
					is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE,
					status VARCHAR(50) NOT NULL DEFAULT 'active',
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
				);
				CREATE INDEX IF NOT EXISTS idx_users_email ON users(LOWER(email));

				CREATE TABLE IF NOT EXISTS organization_memberships (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
					role_id VARCHAR(50) NOT NULL,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					UNIQUE (organization_id, user_id)
				);
				CREATE INDEX IF NOT EXISTS idx_org_memberships_user ON organization_memberships(user_id);
				CREATE INDEX IF NOT EXISTS idx_org_memberships_org ON organization_memberships(organization_id);
			`,
		},
		{
			version: 4,
			ddl: `
				CREATE TABLE IF NOT EXISTS invitations (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
					email VARCHAR(255) NOT NULL,
					role_id VARCHAR(50) NOT NULL,
					token VARCHAR(255) NOT NULL UNIQUE,
					invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
					status VARCHAR(50) NOT NULL DEFAULT 'pending',
					expires_at TIMESTAMPTZ NOT NULL,
					created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
				);
				CREATE INDEX IF NOT EXISTS idx_invitations_org ON invitations(organization_id);
				CREATE INDEX IF NOT EXISTS idx_invitations_token ON invitations(token);
				CREATE INDEX IF NOT EXISTS idx_invitations_email ON invitations(LOWER(email));
			`,
		},
		{
			version: 5,
			ddl: `
				CREATE TABLE IF NOT EXISTS alert_webhooks (
					id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
					organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE UNIQUE,
					webhook_url TEXT NOT NULL,
					secret_token TEXT,
					enabled BOOLEAN NOT NULL DEFAULT true,
					events_filter JSONB,
					updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
				);
				CREATE INDEX IF NOT EXISTS idx_alert_webhooks_org ON alert_webhooks(organization_id);
			`,
		},
	}

	for _, m := range migrations {
		var exists bool
		err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)", m.version).Scan(&exists)
		if err != nil {
			return fmt.Errorf("failed to check migration version %d: %w", m.version, err)
		}
		if exists {
			continue
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("failed to start migration transaction for version %d: %w", m.version, err)
		}

		if _, err := tx.ExecContext(ctx, m.ddl); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("failed to apply migration %d: %w", m.version, err)
		}

		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", m.version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("failed to record migration %d: %w", m.version, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("failed to commit migration %d: %w", m.version, err)
		}
	}

	return nil
}

// SeedDefaults populates baseline organization, environment, workloads, policy, telemetry,
// and default administrator credentials in non-production environments when the store is empty.
func (s *PostgresStore) SeedDefaults(ctx context.Context) error {
	var orgCount int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations").Scan(&orgCount); err != nil {
		return fmt.Errorf("failed to inspect organizations count during seed: %w", err)
	}
	if orgCount > 0 {
		return nil
	}

	now := time.Now().UTC()

	org := &models.Organization{
		ID:        "org-acme-1",
		Name:      "Acme Payments Corp",
		Slug:      "acme-payments",
		Plan:      "business",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.CreateOrganization(ctx, org); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed organization: %w", err)
	}

	env := &models.Environment{
		ID:             "env-prod-1",
		OrganizationID: org.ID,
		Name:           "production-aws",
		TrustDomain:    "prod.acme.securemesh",
		Description:    "Primary production hybrid cloud environment",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.CreateEnvironment(ctx, env); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed environment: %w", err)
	}

	w1 := &models.Workload{
		ID:                  "wld-orders-1",
		OrganizationID:      org.ID,
		EnvironmentID:       env.ID,
		Name:                "order-service",
		SPIFFEID:            "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		Status:              "active",
		ActiveConfigVersion: "v1.0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	w2 := &models.Workload{
		ID:                  "wld-payments-1",
		OrganizationID:      org.ID,
		EnvironmentID:       env.ID,
		Name:                "payment-service",
		SPIFFEID:            "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Status:              "active",
		ActiveConfigVersion: "v1.0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := s.CreateWorkload(ctx, w1); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed workload w1: %w", err)
	}
	if err := s.CreateWorkload(ctx, w2); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed workload w2: %w", err)
	}

	pol := &models.Policy{
		ID:             "pol-orders-to-payments-1",
		OrganizationID: org.ID,
		EnvironmentID:  env.ID,
		Name:           "orders-to-payments",
		Description:    "Authorizes order-service to invoke payment-service charges and refunds via mTLS",
		Status:         "deployed",
		CurrentVersion: 1,
		Rules: []models.PolicyRule{
			{
				SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST", "GET"},
				Paths:               []string{"/v1/charges", "/v1/refunds"},
				Action:              "ALLOW",
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.CreatePolicy(ctx, pol); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed policy: %w", err)
	}

	secEv := &models.SecurityEvent{
		ID:                  "sec-ev-1",
		Timestamp:           now,
		OrganizationID:      org.ID,
		EnvironmentID:       env.ID,
		SourceIdentity:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		DestinationIdentity: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Protocol:            "http",
		Method:              "POST",
		Path:                "/v1/charges",
		Decision:            "PERMITTED",
		Severity:            "INFO",
		PolicyID:            pol.ID,
		PolicyVersion:       1,
	}
	if err := s.RecordSecurityEvent(ctx, secEv); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed security event: %w", err)
	}

	initPayload := map[string]interface{}{
		"policy": pol.Name,
		"status": "deployed",
	}
	pb, _ := json.Marshal(initPayload)
	pHash := sha256.Sum256(pb)
	audEv := &models.AuditEvent{
		ID:             "aud-ev-1",
		OrganizationID: org.ID,
		Timestamp:      now,
		ActorID:        "system-bootstrap",
		ActorRole:      "platform_admin",
		Action:         "POLICY_DEPLOY",
		ResourceType:   "policy",
		ResourceID:     pol.ID,
		PayloadHash:    hex.EncodeToString(pHash[:]),
		Payload:        initPayload,
	}
	if err := s.RecordAuditEvent(ctx, audEv); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed audit event: %w", err)
	}

	// Default Demo Admin User (admin@acme.com / admin123)
	demoUser := &models.User{
		ID:              "usr-admin-1",
		Email:           "admin@acme.com",
		PasswordHash:    "0102030405060708090a0b0c0d0e0f10:28fe5144c5e57d8d7ecc4134c94f9f56e407a13c66100ce6a4188cf2ced97db2",
		FullName:        "Acme Administrator",
		IsPlatformAdmin: true,
		Status:          "active",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.CreateUser(ctx, demoUser); err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			if existing, gErr := s.GetUserByEmail(ctx, demoUser.Email); gErr == nil {
				demoUser = existing
			}
		} else {
			return fmt.Errorf("seed admin user: %w", err)
		}
	}

	membership := &models.OrganizationMembership{
		ID:             "mem-admin-1",
		OrganizationID: org.ID,
		UserID:         demoUser.ID,
		RoleID:         models.RoleOrgAdmin,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.CreateOrganizationMembership(ctx, membership); err != nil && !errors.Is(err, ErrAlreadyExists) {
		return fmt.Errorf("seed admin membership: %w", err)
	}

	return nil
}

// -------------------------------------------------------------------------------------------------
// Users & Organization Memberships
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) CreateUser(ctx context.Context, u *models.User) error {
	if u == nil {
		return ErrInvalidPayload
	}
	u.ID = normalizeUUID(u.ID)
	u.Email = strings.TrimSpace(u.Email)
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	u.UpdatedAt = u.CreatedAt

	query := `
		INSERT INTO users (id, email, password_hash, full_name, is_platform_admin, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := s.db.ExecContext(ctx, query,
		u.ID, u.Email, u.PasswordHash, u.FullName, u.IsPlatformAdmin, u.Status, u.CreatedAt, u.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, fmt.Sprintf("user email '%s'", u.Email))
	}
	return nil
}

func (s *PostgresStore) GetUser(ctx context.Context, id string) (*models.User, error) {
	normID := normalizeUUID(id)
	query := `
		SELECT id, email, password_hash, full_name, is_platform_admin, status, created_at, updated_at
		FROM users
		WHERE id = $1
	`
	var u models.User
	err := s.db.QueryRowContext(ctx, query, normID).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FullName, &u.IsPlatformAdmin, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "user")
	}
	return &u, nil
}

func (s *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	email = strings.TrimSpace(email)
	query := `
		SELECT id, email, password_hash, full_name, is_platform_admin, status, created_at, updated_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
	`
	var u models.User
	err := s.db.QueryRowContext(ctx, query, email).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FullName, &u.IsPlatformAdmin, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "user")
	}
	return &u, nil
}

func (s *PostgresStore) CreateOrganizationMembership(ctx context.Context, m *models.OrganizationMembership) error {
	if m == nil {
		return ErrInvalidPayload
	}
	m.ID = normalizeUUID(m.ID)
	m.OrganizationID = normalizeUUID(m.OrganizationID)
	m.UserID = normalizeUUID(m.UserID)
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	m.UpdatedAt = m.CreatedAt

	query := `
		INSERT INTO organization_memberships (id, organization_id, user_id, role_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := s.db.ExecContext(ctx, query,
		m.ID, m.OrganizationID, m.UserID, m.RoleID, m.CreatedAt, m.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, "organization membership")
	}
	return nil
}

func (s *PostgresStore) GetOrganizationMembership(ctx context.Context, orgID, userID string) (*models.OrganizationMembership, error) {
	normOrgID := normalizeUUID(orgID)
	normUserID := normalizeUUID(userID)

	query := `
		SELECT id, organization_id, user_id, role_id, created_at, updated_at
		FROM organization_memberships
		WHERE organization_id = $1 AND user_id = $2
	`
	var m models.OrganizationMembership
	err := s.db.QueryRowContext(ctx, query, normOrgID, normUserID).Scan(
		&m.ID, &m.OrganizationID, &m.UserID, &m.RoleID, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "organization membership")
	}
	return &m, nil
}

func (s *PostgresStore) ListUserOrganizations(ctx context.Context, userID string) ([]*models.Organization, error) {
	normUserID := normalizeUUID(userID)

	query := `
		SELECT o.id, o.name, o.slug, o.plan, o.status, o.created_at, o.updated_at
		FROM organizations o
		JOIN organization_memberships m ON o.id = m.organization_id
		WHERE m.user_id = $1
		ORDER BY o.created_at ASC
	`
	rows, err := s.db.QueryContext(ctx, query, normUserID)
	if err != nil {
		return nil, mapPqError(err, "list user organizations")
	}
	defer rows.Close()

	out := make([]*models.Organization, 0)
	for rows.Next() {
		var org models.Organization
		if err := rows.Scan(&org.ID, &org.Name, &org.Slug, &org.Plan, &org.Status, &org.CreatedAt, &org.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan user organization: %w", err)
		}
		out = append(out, &org)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListOrganizationMembers(ctx context.Context, orgID string) ([]*models.OrganizationMemberDetails, error) {
	normOrgID := normalizeUUID(orgID)
	query := `
		SELECT m.id, m.organization_id, m.user_id, u.email, u.full_name, m.role_id, u.status, m.created_at
		FROM organization_memberships m
		JOIN users u ON m.user_id = u.id
		WHERE m.organization_id = $1
		ORDER BY m.created_at ASC
	`
	rows, err := s.db.QueryContext(ctx, query, normOrgID)
	if err != nil {
		return nil, mapPqError(err, "list organization members")
	}
	defer rows.Close()

	out := make([]*models.OrganizationMemberDetails, 0)
	for rows.Next() {
		var mem models.OrganizationMemberDetails
		if err := rows.Scan(&mem.ID, &mem.OrganizationID, &mem.UserID, &mem.Email, &mem.FullName, &mem.RoleID, &mem.Status, &mem.JoinedAt); err != nil {
			return nil, fmt.Errorf("failed to scan organization member: %w", err)
		}
		out = append(out, &mem)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateOrganizationMembershipRole(ctx context.Context, orgID, userID, newRole string) error {
	normOrgID := normalizeUUID(orgID)
	normUserID := normalizeUUID(userID)

	query := `
		UPDATE organization_memberships
		SET role_id = $1, updated_at = NOW()
		WHERE organization_id = $2 AND user_id = $3
	`
	res, err := s.db.ExecContext(ctx, query, newRole, normOrgID, normUserID)
	if err != nil {
		return mapPqError(err, "update organization membership role")
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) DeleteOrganizationMembership(ctx context.Context, orgID, userID string) error {
	normOrgID := normalizeUUID(orgID)
	normUserID := normalizeUUID(userID)

	query := `
		DELETE FROM organization_memberships
		WHERE organization_id = $1 AND user_id = $2
	`
	res, err := s.db.ExecContext(ctx, query, normOrgID, normUserID)
	if err != nil {
		return mapPqError(err, "delete organization membership")
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) CreateInvitation(ctx context.Context, inv *models.Invitation) error {
	if inv == nil {
		return ErrInvalidPayload
	}
	inv.ID = normalizeUUID(inv.ID)
	inv.OrganizationID = normalizeUUID(inv.OrganizationID)
	if inv.InvitedBy != "" {
		inv.InvitedBy = normalizeUUID(inv.InvitedBy)
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now().UTC()
	}
	inv.UpdatedAt = inv.CreatedAt

	var invitedByVal interface{}
	if inv.InvitedBy != "" {
		invitedByVal = inv.InvitedBy
	}

	query := `
		INSERT INTO invitations (id, organization_id, email, role_id, token, invited_by, status, expires_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := s.db.ExecContext(ctx, query,
		inv.ID, inv.OrganizationID, strings.ToLower(strings.TrimSpace(inv.Email)), inv.RoleID, inv.Token, invitedByVal, inv.Status, inv.ExpiresAt, inv.CreatedAt, inv.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, "invitation")
	}
	return nil
}

func (s *PostgresStore) GetInvitation(ctx context.Context, orgID, id string) (*models.Invitation, error) {
	normOrgID := normalizeUUID(orgID)
	normID := normalizeUUID(id)

	query := `
		SELECT id, organization_id, email, role_id, token, COALESCE(invited_by::text, ''), status, expires_at, created_at, updated_at
		FROM invitations
		WHERE organization_id = $1 AND id = $2
	`
	var inv models.Invitation
	err := s.db.QueryRowContext(ctx, query, normOrgID, normID).Scan(
		&inv.ID, &inv.OrganizationID, &inv.Email, &inv.RoleID, &inv.Token, &inv.InvitedBy, &inv.Status, &inv.ExpiresAt, &inv.CreatedAt, &inv.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "invitation")
	}
	return &inv, nil
}

func (s *PostgresStore) GetInvitationByToken(ctx context.Context, token string) (*models.Invitation, error) {
	query := `
		SELECT id, organization_id, email, role_id, token, COALESCE(invited_by::text, ''), status, expires_at, created_at, updated_at
		FROM invitations
		WHERE token = $1
	`
	var inv models.Invitation
	err := s.db.QueryRowContext(ctx, query, token).Scan(
		&inv.ID, &inv.OrganizationID, &inv.Email, &inv.RoleID, &inv.Token, &inv.InvitedBy, &inv.Status, &inv.ExpiresAt, &inv.CreatedAt, &inv.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "invitation")
	}
	return &inv, nil
}

func (s *PostgresStore) ListOrganizationInvitations(ctx context.Context, orgID string) ([]*models.Invitation, error) {
	normOrgID := normalizeUUID(orgID)
	query := `
		SELECT id, organization_id, email, role_id, token, COALESCE(invited_by::text, ''), status, expires_at, created_at, updated_at
		FROM invitations
		WHERE organization_id = $1
		ORDER BY created_at DESC
	`
	rows, err := s.db.QueryContext(ctx, query, normOrgID)
	if err != nil {
		return nil, mapPqError(err, "list invitations")
	}
	defer rows.Close()

	out := make([]*models.Invitation, 0)
	for rows.Next() {
		var inv models.Invitation
		if err := rows.Scan(&inv.ID, &inv.OrganizationID, &inv.Email, &inv.RoleID, &inv.Token, &inv.InvitedBy, &inv.Status, &inv.ExpiresAt, &inv.CreatedAt, &inv.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan invitation: %w", err)
		}
		out = append(out, &inv)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateInvitation(ctx context.Context, inv *models.Invitation) error {
	if inv == nil {
		return ErrInvalidPayload
	}
	inv.ID = normalizeUUID(inv.ID)
	inv.OrganizationID = normalizeUUID(inv.OrganizationID)
	inv.UpdatedAt = time.Now().UTC()

	var invitedByVal interface{}
	if inv.InvitedBy != "" {
		invitedByVal = normalizeUUID(inv.InvitedBy)
	}

	query := `
		UPDATE invitations
		SET email = $1, role_id = $2, token = $3, invited_by = $4, status = $5, expires_at = $6, updated_at = $7
		WHERE id = $8 AND organization_id = $9
	`
	res, err := s.db.ExecContext(ctx, query,
		strings.ToLower(strings.TrimSpace(inv.Email)), inv.RoleID, inv.Token, invitedByVal, inv.Status, inv.ExpiresAt, inv.UpdatedAt, inv.ID, inv.OrganizationID,
	)
	if err != nil {
		return mapPqError(err, "update invitation")
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// -------------------------------------------------------------------------------------------------
// Organizations
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) CreateOrganization(ctx context.Context, org *models.Organization) error {
	if org == nil {
		return ErrInvalidPayload
	}
	org.ID = normalizeUUID(org.ID)
	if org.CreatedAt.IsZero() {
		org.CreatedAt = time.Now().UTC()
	}
	org.UpdatedAt = org.CreatedAt

	query := `
		INSERT INTO organizations (id, name, slug, plan, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := s.db.ExecContext(ctx, query,
		org.ID, org.Name, org.Slug, org.Plan, org.Status, org.CreatedAt, org.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, fmt.Sprintf("organization slug '%s'", org.Slug))
	}
	return nil
}

func (s *PostgresStore) GetOrganization(ctx context.Context, id string) (*models.Organization, error) {
	normID := normalizeUUID(id)
	query := `
		SELECT id, name, slug, plan, status, created_at, updated_at
		FROM organizations
		WHERE id = $1
	`
	var org models.Organization
	err := s.db.QueryRowContext(ctx, query, normID).Scan(
		&org.ID, &org.Name, &org.Slug, &org.Plan, &org.Status, &org.CreatedAt, &org.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "organization")
	}
	return &org, nil
}

func (s *PostgresStore) ListOrganizations(ctx context.Context) ([]*models.Organization, error) {
	query := `
		SELECT id, name, slug, plan, status, created_at, updated_at
		FROM organizations
		ORDER BY created_at ASC
	`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, mapPqError(err, "organizations")
	}
	defer rows.Close()

	out := make([]*models.Organization, 0)
	for rows.Next() {
		var org models.Organization
		if err := rows.Scan(&org.ID, &org.Name, &org.Slug, &org.Plan, &org.Status, &org.CreatedAt, &org.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan organization: %w", err)
		}
		out = append(out, &org)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// -------------------------------------------------------------------------------------------------
// Environments
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) CreateEnvironment(ctx context.Context, env *models.Environment) error {
	if env == nil {
		return ErrInvalidPayload
	}
	env.ID = normalizeUUID(env.ID)
	env.OrganizationID = normalizeUUID(env.OrganizationID)
	if env.CreatedAt.IsZero() {
		env.CreatedAt = time.Now().UTC()
	}
	env.UpdatedAt = env.CreatedAt

	query := `
		INSERT INTO environments (id, organization_id, name, trust_domain, description, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := s.db.ExecContext(ctx, query,
		env.ID, env.OrganizationID, env.Name, env.TrustDomain, env.Description, env.CreatedAt, env.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, fmt.Sprintf("environment '%s' in organization", env.Name))
	}
	return nil
}

func (s *PostgresStore) GetEnvironment(ctx context.Context, orgID, envID string) (*models.Environment, error) {
	normEnvID := normalizeUUID(envID)
	query := `
		SELECT id, organization_id, name, trust_domain, description, created_at, updated_at
		FROM environments
		WHERE id = $1
	`
	var env models.Environment
	err := s.db.QueryRowContext(ctx, query, normEnvID).Scan(
		&env.ID, &env.OrganizationID, &env.Name, &env.TrustDomain, &env.Description, &env.CreatedAt, &env.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "environment")
	}

	if orgID != "" && env.OrganizationID != normalizeUUID(orgID) {
		return nil, ErrAccessDenied
	}
	return &env, nil
}

func (s *PostgresStore) ListEnvironments(ctx context.Context, orgID string) ([]*models.Environment, error) {
	normOrgID := normalizeUUID(orgID)
	query := `
		SELECT id, organization_id, name, trust_domain, description, created_at, updated_at
		FROM environments
		WHERE organization_id = $1
		ORDER BY created_at ASC
	`
	rows, err := s.db.QueryContext(ctx, query, normOrgID)
	if err != nil {
		return nil, mapPqError(err, "environments")
	}
	defer rows.Close()

	out := make([]*models.Environment, 0)
	for rows.Next() {
		var env models.Environment
		if err := rows.Scan(&env.ID, &env.OrganizationID, &env.Name, &env.TrustDomain, &env.Description, &env.CreatedAt, &env.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan environment: %w", err)
		}
		out = append(out, &env)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateEnvironment(ctx context.Context, env *models.Environment) error {
	if env == nil {
		return ErrInvalidPayload
	}
	normID := normalizeUUID(env.ID)
	normOrgID := normalizeUUID(env.OrganizationID)
	env.UpdatedAt = time.Now().UTC()

	query := `
		UPDATE environments
		SET name = $1, description = $2, updated_at = $3
		WHERE id = $4 AND organization_id = $5
	`
	res, err := s.db.ExecContext(ctx, query, env.Name, env.Description, env.UpdatedAt, normID, normOrgID)
	if err != nil {
		return mapPqError(err, fmt.Sprintf("environment name '%s'", env.Name))
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) DeleteEnvironment(ctx context.Context, orgID, envID string) error {
	normID := normalizeUUID(envID)
	normOrgID := normalizeUUID(orgID)

	query := `
		DELETE FROM environments
		WHERE id = $1 AND organization_id = $2
	`
	res, err := s.db.ExecContext(ctx, query, normID, normOrgID)
	if err != nil {
		return mapPqError(err, "delete environment")
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// -------------------------------------------------------------------------------------------------
// Workloads
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) CreateWorkload(ctx context.Context, w *models.Workload) error {
	if w == nil {
		return ErrInvalidPayload
	}
	w.ID = normalizeUUID(w.ID)
	w.OrganizationID = normalizeUUID(w.OrganizationID)
	w.EnvironmentID = normalizeUUID(w.EnvironmentID)

	// Verify environment belongs to workload's organization
	var envOrgID string
	err := s.db.QueryRowContext(ctx, "SELECT organization_id FROM environments WHERE id = $1", w.EnvironmentID).Scan(&envOrgID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: environment does not exist", ErrNotFound)
		}
		return mapPqError(err, "workload environment check")
	}
	if envOrgID != w.OrganizationID {
		return ErrAccessDenied
	}

	if w.CreatedAt.IsZero() {
		w.CreatedAt = time.Now().UTC()
	}
	w.UpdatedAt = w.CreatedAt
	if w.Status == "" {
		w.Status = "active"
	}

	query := `
		INSERT INTO workloads (id, organization_id, environment_id, name, spiffe_id, status, active_config_version, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err = s.db.ExecContext(ctx, query,
		w.ID, w.OrganizationID, w.EnvironmentID, w.Name, w.SPIFFEID, w.Status, w.ActiveConfigVersion, w.CreatedAt, w.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, fmt.Sprintf("workload '%s' in environment", w.Name))
	}
	return nil
}

func (s *PostgresStore) GetWorkload(ctx context.Context, orgID, workloadID string) (*models.Workload, error) {
	normWorkloadID := normalizeUUID(workloadID)
	query := `
		SELECT id, organization_id, environment_id, name, spiffe_id, status, active_config_version, last_heartbeat, created_at, updated_at
		FROM workloads
		WHERE id = $1
	`
	var w models.Workload
	err := s.db.QueryRowContext(ctx, query, normWorkloadID).Scan(
		&w.ID, &w.OrganizationID, &w.EnvironmentID, &w.Name, &w.SPIFFEID, &w.Status, &w.ActiveConfigVersion, &w.LastHeartbeat, &w.CreatedAt, &w.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "workload")
	}

	if orgID != "" && w.OrganizationID != normalizeUUID(orgID) {
		return nil, ErrAccessDenied
	}
	return &w, nil
}

func (s *PostgresStore) ListWorkloads(ctx context.Context, orgID, envID string) ([]*models.Workload, error) {
	var query string
	var args []interface{}

	if orgID != "" && envID != "" {
		query = `SELECT id, organization_id, environment_id, name, spiffe_id, status, active_config_version, last_heartbeat, created_at, updated_at FROM workloads WHERE organization_id = $1 AND environment_id = $2 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(orgID), normalizeUUID(envID)}
	} else if orgID != "" {
		query = `SELECT id, organization_id, environment_id, name, spiffe_id, status, active_config_version, last_heartbeat, created_at, updated_at FROM workloads WHERE organization_id = $1 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(orgID)}
	} else if envID != "" {
		query = `SELECT id, organization_id, environment_id, name, spiffe_id, status, active_config_version, last_heartbeat, created_at, updated_at FROM workloads WHERE environment_id = $1 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(envID)}
	} else {
		query = `SELECT id, organization_id, environment_id, name, spiffe_id, status, active_config_version, last_heartbeat, created_at, updated_at FROM workloads ORDER BY created_at ASC`
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapPqError(err, "workloads")
	}
	defer rows.Close()

	out := make([]*models.Workload, 0)
	for rows.Next() {
		var w models.Workload
		if err := rows.Scan(&w.ID, &w.OrganizationID, &w.EnvironmentID, &w.Name, &w.SPIFFEID, &w.Status, &w.ActiveConfigVersion, &w.LastHeartbeat, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan workload: %w", err)
		}
		out = append(out, &w)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateWorkload(ctx context.Context, w *models.Workload) error {
	if w == nil {
		return ErrInvalidPayload
	}
	normID := normalizeUUID(w.ID)
	w.UpdatedAt = time.Now().UTC()

	var query string
	var args []interface{}
	if w.OrganizationID != "" {
		normOrgID := normalizeUUID(w.OrganizationID)
		query = `
			UPDATE workloads
			SET status = $1, active_config_version = $2, last_heartbeat = $3, updated_at = $4
			WHERE id = $5 AND organization_id = $6
		`
		args = []interface{}{w.Status, w.ActiveConfigVersion, w.LastHeartbeat, w.UpdatedAt, normID, normOrgID}
	} else {
		query = `
			UPDATE workloads
			SET status = $1, active_config_version = $2, last_heartbeat = $3, updated_at = $4
			WHERE id = $5
		`
		args = []interface{}{w.Status, w.ActiveConfigVersion, w.LastHeartbeat, w.UpdatedAt, normID}
	}

	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return mapPqError(err, "update workload")
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// -------------------------------------------------------------------------------------------------
// Policies & Policy Versions
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) CreatePolicy(ctx context.Context, p *models.Policy) error {
	if p == nil {
		return ErrInvalidPayload
	}
	p.ID = normalizeUUID(p.ID)
	p.OrganizationID = normalizeUUID(p.OrganizationID)
	p.EnvironmentID = normalizeUUID(p.EnvironmentID)

	// Verify environment belongs to policy organization
	var envOrgID string
	err := s.db.QueryRowContext(ctx, "SELECT organization_id FROM environments WHERE id = $1", p.EnvironmentID).Scan(&envOrgID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: environment does not exist", ErrNotFound)
		}
		return mapPqError(err, "policy environment check")
	}
	if envOrgID != p.OrganizationID {
		return ErrAccessDenied
	}

	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	p.UpdatedAt = p.CreatedAt
	if p.Status == "" {
		p.Status = "draft"
	}
	if p.CurrentVersion <= 0 {
		p.CurrentVersion = 1
	}

	// Transaction to insert policy and initial policy_version atomically
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to start policy creation tx: %w", err)
	}

	policyQuery := `
		INSERT INTO policies (id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err = tx.ExecContext(ctx, policyQuery,
		p.ID, p.OrganizationID, p.EnvironmentID, p.Name, p.Description, p.Status, p.CurrentVersion, p.CreatedAt, p.UpdatedAt,
	)
	if err != nil {
		_ = tx.Rollback()
		return mapPqError(err, fmt.Sprintf("policy '%s' in environment", p.Name))
	}

	rulesJSON, err := json.Marshal(p.Rules)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("failed to marshal policy rules: %w", err)
	}
	hSum := sha256.Sum256(rulesJSON)
	compiledHash := hex.EncodeToString(hSum[:])

	verID := generateUUID()
	versionQuery := `
		INSERT INTO policy_versions (id, policy_id, version, rules, compiled_hash, change_summary, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err = tx.ExecContext(ctx, versionQuery,
		verID, p.ID, p.CurrentVersion, rulesJSON, compiledHash, "Initial policy version", p.CreatedAt,
	)
	if err != nil {
		_ = tx.Rollback()
		return mapPqError(err, "policy version")
	}

	return tx.Commit()
}

func (s *PostgresStore) GetPolicy(ctx context.Context, orgID, policyID string) (*models.Policy, error) {
	normPolicyID := normalizeUUID(policyID)
	query := `
		SELECT id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at
		FROM policies
		WHERE id = $1
	`
	var p models.Policy
	err := s.db.QueryRowContext(ctx, query, normPolicyID).Scan(
		&p.ID, &p.OrganizationID, &p.EnvironmentID, &p.Name, &p.Description, &p.Status, &p.CurrentVersion, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "policy")
	}

	if orgID != "" && p.OrganizationID != normalizeUUID(orgID) {
		return nil, ErrAccessDenied
	}

	// Fetch rules for current version
	var rulesJSON []byte
	err = s.db.QueryRowContext(ctx, "SELECT rules FROM policy_versions WHERE policy_id = $1 AND version = $2", p.ID, p.CurrentVersion).Scan(&rulesJSON)
	if err == nil && len(rulesJSON) > 0 {
		_ = json.Unmarshal(rulesJSON, &p.Rules)
	}

	return &p, nil
}

func (s *PostgresStore) ListPolicies(ctx context.Context, orgID, envID string) ([]*models.Policy, error) {
	var query string
	var args []interface{}

	if orgID != "" && envID != "" {
		query = `SELECT id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at FROM policies WHERE organization_id = $1 AND environment_id = $2 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(orgID), normalizeUUID(envID)}
	} else if orgID != "" {
		query = `SELECT id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at FROM policies WHERE organization_id = $1 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(orgID)}
	} else if envID != "" {
		query = `SELECT id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at FROM policies WHERE environment_id = $1 ORDER BY created_at ASC`
		args = []interface{}{normalizeUUID(envID)}
	} else {
		query = `SELECT id, organization_id, environment_id, name, description, status, current_version, created_at, updated_at FROM policies ORDER BY created_at ASC`
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapPqError(err, "policies")
	}
	defer rows.Close()

	out := make([]*models.Policy, 0)
	for rows.Next() {
		var p models.Policy
		if err := rows.Scan(&p.ID, &p.OrganizationID, &p.EnvironmentID, &p.Name, &p.Description, &p.Status, &p.CurrentVersion, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan policy: %w", err)
		}

		// Load current version rules
		var rulesJSON []byte
		_ = s.db.QueryRowContext(ctx, "SELECT rules FROM policy_versions WHERE policy_id = $1 AND version = $2", p.ID, p.CurrentVersion).Scan(&rulesJSON)
		if len(rulesJSON) > 0 {
			_ = json.Unmarshal(rulesJSON, &p.Rules)
		}

		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdatePolicy(ctx context.Context, p *models.Policy) error {
	if p == nil {
		return ErrInvalidPayload
	}
	normPolicyID := normalizeUUID(p.ID)
	normOrgID := normalizeUUID(p.OrganizationID)

	var existingOrgID string
	err := s.db.QueryRowContext(ctx, "SELECT organization_id FROM policies WHERE id = $1", normPolicyID).Scan(&existingOrgID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return mapPqError(err, "policy update check")
	}
	if normOrgID != "" && existingOrgID != normOrgID {
		return ErrAccessDenied
	}

	p.UpdatedAt = time.Now().UTC()
	query := `
		UPDATE policies
		SET name = $1, description = $2, status = $3, current_version = $4, updated_at = $5
		WHERE id = $6
	`
	_, err = s.db.ExecContext(ctx, query, p.Name, p.Description, p.Status, p.CurrentVersion, p.UpdatedAt, normPolicyID)
	if err != nil {
		return mapPqError(err, "update policy")
	}
	return nil
}

func (s *PostgresStore) CreatePolicyVersion(ctx context.Context, pv *models.PolicyVersion) error {
	if pv == nil {
		return ErrInvalidPayload
	}
	pv.ID = normalizeUUID(pv.ID)
	pv.PolicyID = normalizeUUID(pv.PolicyID)
	if pv.CreatedAt.IsZero() {
		pv.CreatedAt = time.Now().UTC()
	}

	rulesJSON, err := json.Marshal(pv.Rules)
	if err != nil {
		return fmt.Errorf("failed to marshal policy rules: %w", err)
	}

	var xdsJSON []byte
	if len(pv.CompiledXDS) > 0 {
		xdsJSON = pv.CompiledXDS
	}

	query := `
		INSERT INTO policy_versions (id, policy_id, version, rules, compiled_hash, compiled_xds, change_summary, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err = s.db.ExecContext(ctx, query,
		pv.ID, pv.PolicyID, pv.Version, rulesJSON, pv.CompiledHash, xdsJSON, pv.ChangeSummary, pv.CreatedAt,
	)
	if err != nil {
		return mapPqError(err, "policy version")
	}
	return nil
}

func (s *PostgresStore) ListPolicyVersions(ctx context.Context, policyID string) ([]*models.PolicyVersion, error) {
	normPolicyID := normalizeUUID(policyID)
	query := `
		SELECT id, policy_id, version, rules, compiled_hash, compiled_xds, change_summary, created_at
		FROM policy_versions
		WHERE policy_id = $1
		ORDER BY version ASC
	`
	rows, err := s.db.QueryContext(ctx, query, normPolicyID)
	if err != nil {
		return nil, mapPqError(err, "policy versions")
	}
	defer rows.Close()

	out := make([]*models.PolicyVersion, 0)
	for rows.Next() {
		var pv models.PolicyVersion
		var rulesJSON []byte
		var xdsJSON []byte
		var changeSummary sql.NullString
		if err := rows.Scan(&pv.ID, &pv.PolicyID, &pv.Version, &rulesJSON, &pv.CompiledHash, &xdsJSON, &changeSummary, &pv.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan policy version: %w", err)
		}
		if changeSummary.Valid {
			pv.ChangeSummary = changeSummary.String
		}
		if len(rulesJSON) > 0 {
			_ = json.Unmarshal(rulesJSON, &pv.Rules)
		}
		if len(xdsJSON) > 0 {
			pv.CompiledXDS = xdsJSON
		}
		out = append(out, &pv)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreatePolicyDeployment(ctx context.Context, d *models.PolicyDeployment) error {
	if d == nil {
		return ErrInvalidPayload
	}
	d.ID = normalizeUUID(d.ID)
	d.OrganizationID = normalizeUUID(d.OrganizationID)
	d.PolicyID = normalizeUUID(d.PolicyID)
	if d.DeployedAt.IsZero() {
		d.DeployedAt = time.Now().UTC()
	}

	query := `
		INSERT INTO policy_deployments (id, organization_id, policy_id, policy_version, status, deployed_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := s.db.ExecContext(ctx, query,
		d.ID, d.OrganizationID, d.PolicyID, d.PolicyVersion, d.Status, d.DeployedAt,
	)
	if err != nil {
		return mapPqError(err, "policy deployment")
	}
	return nil
}

func (s *PostgresStore) GetPolicyDeployment(ctx context.Context, orgID, deploymentID string) (*models.PolicyDeployment, error) {
	normDeploymentID := normalizeUUID(deploymentID)
	query := `
		SELECT id, organization_id, policy_id, policy_version, status, deployed_at, completed_at
		FROM policy_deployments
		WHERE id = $1
	`
	var d models.PolicyDeployment
	var completedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, query, normDeploymentID).Scan(
		&d.ID, &d.OrganizationID, &d.PolicyID, &d.PolicyVersion, &d.Status, &d.DeployedAt, &completedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "policy deployment")
	}

	if completedAt.Valid {
		d.CompletedAt = &completedAt.Time
	}

	if orgID != "" && d.OrganizationID != normalizeUUID(orgID) {
		return nil, ErrAccessDenied
	}
	return &d, nil
}

// -------------------------------------------------------------------------------------------------
// Audit Events & Security Telemetry
// -------------------------------------------------------------------------------------------------

func (s *PostgresStore) RecordAuditEvent(ctx context.Context, event *models.AuditEvent) error {
	if event == nil {
		return ErrInvalidPayload
	}
	event.ID = normalizeUUID(event.ID)
	event.OrganizationID = normalizeUUID(event.OrganizationID)
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	payloadJSON, err := json.Marshal(event.Payload)
	if err != nil {
		payloadJSON = []byte("null")
	}
	h := sha256.Sum256(payloadJSON)
	event.PayloadHash = hex.EncodeToString(h[:])

	query := `
		INSERT INTO audit_events (id, organization_id, timestamp, actor_id, actor_role, action, resource_type, resource_id, ip_address, payload, payload_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err = s.db.ExecContext(ctx, query,
		event.ID, event.OrganizationID, event.Timestamp, event.ActorID, event.ActorRole, event.Action,
		event.ResourceType, event.ResourceID, event.IPAddress, payloadJSON, event.PayloadHash,
	)
	if err != nil {
		return mapPqError(err, "record audit event")
	}
	return nil
}

func (s *PostgresStore) ListAuditEvents(ctx context.Context, orgID string, limit int) ([]*models.AuditEvent, error) {
	normOrgID := normalizeUUID(orgID)
	if limit <= 0 {
		limit = 100
	}
	query := `
		SELECT id, organization_id, timestamp, actor_id, actor_role, action, resource_type, resource_id, ip_address, payload, payload_hash
		FROM audit_events
		WHERE organization_id = $1
		ORDER BY timestamp DESC
		LIMIT $2
	`
	rows, err := s.db.QueryContext(ctx, query, normOrgID, limit)
	if err != nil {
		return nil, mapPqError(err, "audit events")
	}
	defer rows.Close()

	out := make([]*models.AuditEvent, 0)
	for rows.Next() {
		var a models.AuditEvent
		var payloadJSON []byte
		var ipAddr sql.NullString
		if err := rows.Scan(
			&a.ID, &a.OrganizationID, &a.Timestamp, &a.ActorID, &a.ActorRole,
			&a.Action, &a.ResourceType, &a.ResourceID, &ipAddr, &payloadJSON, &a.PayloadHash,
		); err != nil {
			return nil, fmt.Errorf("failed to scan audit event: %w", err)
		}
		if ipAddr.Valid {
			a.IPAddress = ipAddr.String
		}
		if len(payloadJSON) > 0 {
			_ = json.Unmarshal(payloadJSON, &a.Payload)
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RecordSecurityEvent(ctx context.Context, event *models.SecurityEvent) error {
	if event == nil {
		return ErrInvalidPayload
	}
	event.ID = normalizeUUID(event.ID)
	event.OrganizationID = normalizeUUID(event.OrganizationID)
	var envID *string
	if event.EnvironmentID != "" {
		eID := normalizeUUID(event.EnvironmentID)
		event.EnvironmentID = eID
		envID = &eID
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	var policyID *string
	if event.PolicyID != "" {
		pID := normalizeUUID(event.PolicyID)
		policyID = &pID
	}

	query := `
		INSERT INTO security_events (id, timestamp, organization_id, environment_id, source_identity, destination_identity, protocol, method, path, decision, severity, policy_id, policy_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`
	_, err := s.db.ExecContext(ctx, query,
		event.ID, event.Timestamp, event.OrganizationID, envID,
		event.SourceIdentity, event.DestinationIdentity, event.Protocol, event.Method, event.Path,
		event.Decision, event.Severity, policyID, event.PolicyVersion,
	)
	if err != nil {
		return mapPqError(err, "record security event")
	}
	return nil
}

func (s *PostgresStore) ListSecurityEvents(ctx context.Context, orgID string, envID string, limit int) ([]*models.SecurityEvent, error) {
	normOrgID := normalizeUUID(orgID)
	if limit <= 0 {
		limit = 100
	}

	var query string
	var args []interface{}
	if envID != "" {
		query = `
			SELECT id, timestamp, organization_id, environment_id, source_identity, destination_identity, protocol, method, path, decision, severity, policy_id, policy_version
			FROM security_events
			WHERE organization_id = $1 AND environment_id = $2
			ORDER BY timestamp DESC
			LIMIT $3
		`
		args = []interface{}{normOrgID, normalizeUUID(envID), limit}
	} else {
		query = `
			SELECT id, timestamp, organization_id, environment_id, source_identity, destination_identity, protocol, method, path, decision, severity, policy_id, policy_version
			FROM security_events
			WHERE organization_id = $1
			ORDER BY timestamp DESC
			LIMIT $2
		`
		args = []interface{}{normOrgID, limit}
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapPqError(err, "security events")
	}
	defer rows.Close()

	out := make([]*models.SecurityEvent, 0)
	for rows.Next() {
		var e models.SecurityEvent
		var envID sql.NullString
		var policyID sql.NullString
		var method sql.NullString
		var path sql.NullString
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &e.OrganizationID, &envID, &e.SourceIdentity, &e.DestinationIdentity,
			&e.Protocol, &method, &path, &e.Decision, &e.Severity, &policyID, &e.PolicyVersion,
		); err != nil {
			return nil, fmt.Errorf("failed to scan security event: %w", err)
		}
		if envID.Valid {
			e.EnvironmentID = envID.String
		}
		if policyID.Valid {
			e.PolicyID = policyID.String
		}
		if method.Valid {
			e.Method = method.String
		}
		if path.Valid {
			e.Path = path.String
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// -------------------------------------------------------------------------------------------------
// Helpers & Error Mapping
// -------------------------------------------------------------------------------------------------

// normalizeUUID ensures an ID conforms to standard PostgreSQL 128-bit UUID format.
// If input is empty, a random UUID v4 is generated.
// If input is a non-UUID string (e.g. "org-acme-1"), it is mapped deterministically to a valid UUIDv5.
func normalizeUUID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return generateUUID()
	}
	// Standard 36-char hyphenated UUID (e.g. 550e8400-e29b-41d4-a716-446655440000)
	if len(id) == 36 && strings.Count(id, "-") == 4 {
		return id
	}
	// 32-char hex string
	if len(id) == 32 {
		return fmt.Sprintf("%s-%s-%s-%s-%s", id[0:8], id[8:12], id[12:16], id[16:20], id[20:32])
	}
	// Deterministic namespace mapping for alphanumeric IDs
	h := sha256.Sum256([]byte("securemesh-uuid-ns:" + id))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// generateUUID generates a cryptographically random RFC 4122 UUID v4.
func generateUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// mapPqError translates driver-level PostgreSQL error codes into domain errors.
func mapPqError(err error, resourceHint string) error {
	if err == nil {
		return nil
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", ErrAlreadyExists, resourceHint)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: referenced %s does not exist", ErrNotFound, resourceHint)
		case "23502", "23514": // not_null_violation, check_violation
			return fmt.Errorf("%w: %s (%s)", ErrInvalidPayload, resourceHint, pqErr.Message)
		}
	}
	return err
}

func (s *PostgresStore) GetAlertWebhook(ctx context.Context, orgID string) (*models.AlertWebhookConfig, error) {
	normOrgID := normalizeUUID(orgID)
	query := `
		SELECT id, organization_id, webhook_url, secret_token, enabled, events_filter, updated_at
		FROM alert_webhooks
		WHERE organization_id = $1
	`
	var cfg models.AlertWebhookConfig
	var secretToken sql.NullString
	var filterJSON []byte

	err := s.db.QueryRowContext(ctx, query, normOrgID).Scan(
		&cfg.ID, &cfg.OrganizationID, &cfg.WebhookURL, &secretToken, &cfg.Enabled, &filterJSON, &cfg.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapPqError(err, "alert webhook")
	}
	if secretToken.Valid {
		cfg.SecretToken = secretToken.String
	}
	if len(filterJSON) > 0 {
		_ = json.Unmarshal(filterJSON, &cfg.EventsFilter)
	}
	return &cfg, nil
}

func (s *PostgresStore) SaveAlertWebhook(ctx context.Context, cfg *models.AlertWebhookConfig) error {
	if cfg == nil {
		return ErrInvalidPayload
	}
	cfg.ID = normalizeUUID(cfg.ID)
	cfg.OrganizationID = normalizeUUID(cfg.OrganizationID)
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now().UTC()
	}

	filterJSON, err := json.Marshal(cfg.EventsFilter)
	if err != nil {
		filterJSON = []byte("[]")
	}

	query := `
		INSERT INTO alert_webhooks (id, organization_id, webhook_url, secret_token, enabled, events_filter, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (organization_id) DO UPDATE
		SET webhook_url = EXCLUDED.webhook_url,
		    secret_token = EXCLUDED.secret_token,
		    enabled = EXCLUDED.enabled,
		    events_filter = EXCLUDED.events_filter,
		    updated_at = EXCLUDED.updated_at
	`
	_, err = s.db.ExecContext(ctx, query,
		cfg.ID, cfg.OrganizationID, cfg.WebhookURL, cfg.SecretToken, cfg.Enabled, filterJSON, cfg.UpdatedAt,
	)
	if err != nil {
		return mapPqError(err, "alert webhook")
	}
	return nil
}
