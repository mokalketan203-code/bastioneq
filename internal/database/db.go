package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bastioneq/bastioneq/internal/models"
)

var (
	ErrNotFound       = errors.New("resource not found")
	ErrAlreadyExists  = errors.New("resource already exists")
	ErrAccessDenied   = errors.New("cross-tenant access denied")
	ErrInvalidPayload = errors.New("invalid payload")
)

// Store defines all data persistence operations required by the BastionEQ Control Plane.
type Store interface {
	Ping(ctx context.Context) error
	Close() error

	// Users & Memberships
	CreateUser(ctx context.Context, u *models.User) error
	GetUser(ctx context.Context, id string) (*models.User, error)
	GetUserByEmail(ctx context.Context, email string) (*models.User, error)
	CreateOrganizationMembership(ctx context.Context, m *models.OrganizationMembership) error
	GetOrganizationMembership(ctx context.Context, orgID, userID string) (*models.OrganizationMembership, error)
	ListUserOrganizations(ctx context.Context, userID string) ([]*models.Organization, error)
	ListOrganizationMembers(ctx context.Context, orgID string) ([]*models.OrganizationMemberDetails, error)
	UpdateOrganizationMembershipRole(ctx context.Context, orgID, userID, newRole string) error
	DeleteOrganizationMembership(ctx context.Context, orgID, userID string) error

	// Invitations
	CreateInvitation(ctx context.Context, inv *models.Invitation) error
	GetInvitation(ctx context.Context, orgID, id string) (*models.Invitation, error)
	GetInvitationByToken(ctx context.Context, token string) (*models.Invitation, error)
	ListOrganizationInvitations(ctx context.Context, orgID string) ([]*models.Invitation, error)
	UpdateInvitation(ctx context.Context, inv *models.Invitation) error

	// Organizations
	CreateOrganization(ctx context.Context, org *models.Organization) error
	GetOrganization(ctx context.Context, id string) (*models.Organization, error)
	ListOrganizations(ctx context.Context) ([]*models.Organization, error)

	// Environments
	CreateEnvironment(ctx context.Context, env *models.Environment) error
	GetEnvironment(ctx context.Context, orgID, envID string) (*models.Environment, error)
	ListEnvironments(ctx context.Context, orgID string) ([]*models.Environment, error)
	UpdateEnvironment(ctx context.Context, env *models.Environment) error
	DeleteEnvironment(ctx context.Context, orgID, envID string) error

	// Workloads
	CreateWorkload(ctx context.Context, w *models.Workload) error
	GetWorkload(ctx context.Context, orgID, workloadID string) (*models.Workload, error)
	ListWorkloads(ctx context.Context, orgID, envID string) ([]*models.Workload, error)
	UpdateWorkload(ctx context.Context, w *models.Workload) error

	// Policies
	CreatePolicy(ctx context.Context, p *models.Policy) error
	GetPolicy(ctx context.Context, orgID, policyID string) (*models.Policy, error)
	ListPolicies(ctx context.Context, orgID, envID string) ([]*models.Policy, error)
	UpdatePolicy(ctx context.Context, p *models.Policy) error

	// Policy Versions & Deployments
	CreatePolicyVersion(ctx context.Context, pv *models.PolicyVersion) error
	ListPolicyVersions(ctx context.Context, policyID string) ([]*models.PolicyVersion, error)
	CreatePolicyDeployment(ctx context.Context, d *models.PolicyDeployment) error
	GetPolicyDeployment(ctx context.Context, orgID, deploymentID string) (*models.PolicyDeployment, error)

	// Audit & Security Telemetry
	RecordAuditEvent(ctx context.Context, event *models.AuditEvent) error
	ListAuditEvents(ctx context.Context, orgID string, limit int) ([]*models.AuditEvent, error)
	RecordSecurityEvent(ctx context.Context, event *models.SecurityEvent) error
	ListSecurityEvents(ctx context.Context, orgID string, envID string, limit int) ([]*models.SecurityEvent, error)

	// Webhooks & Alerts
	GetAlertWebhook(ctx context.Context, orgID string) (*models.AlertWebhookConfig, error)
	SaveAlertWebhook(ctx context.Context, cfg *models.AlertWebhookConfig) error
}

// MemoryStore is an in-memory, thread-safe implementation of Store for development and testing.
type MemoryStore struct {
	mu             sync.RWMutex
	users          map[string]*models.User
	userEmails     map[string]string // lowercase email -> id
	memberships    map[string]*models.OrganizationMembership
	orgs           map[string]*models.Organization
	orgSlugs       map[string]string // slug -> id
	envs           map[string]*models.Environment
	workloads      map[string]*models.Workload
	policies       map[string]*models.Policy
	policyVersions map[string][]*models.PolicyVersion
	deployments    map[string]*models.PolicyDeployment
	auditLogs        []*models.AuditEvent
	securityEvents   []*models.SecurityEvent
	invitations      map[string]*models.Invitation
	invitationTokens map[string]string // token -> invitation ID
	alertWebhooks    map[string]*models.AlertWebhookConfig
	healthy          bool
}

// NewMemoryStore creates a clean in-memory store initialized with baseline bootstrap data.
func NewMemoryStore() *MemoryStore {
	store := &MemoryStore{
		users:            make(map[string]*models.User),
		userEmails:       make(map[string]string),
		memberships:      make(map[string]*models.OrganizationMembership),
		orgs:             make(map[string]*models.Organization),
		orgSlugs:         make(map[string]string),
		envs:             make(map[string]*models.Environment),
		workloads:        make(map[string]*models.Workload),
		policies:         make(map[string]*models.Policy),
		policyVersions:   make(map[string][]*models.PolicyVersion),
		deployments:      make(map[string]*models.PolicyDeployment),
		auditLogs:        make([]*models.AuditEvent, 0),
		securityEvents:   make([]*models.SecurityEvent, 0),
		invitations:      make(map[string]*models.Invitation),
		invitationTokens: make(map[string]string),
		alertWebhooks:    make(map[string]*models.AlertWebhookConfig),
		healthy:          true,
	}
	store.SeedDefaults()
	return store
}

// SeedDefaults populates standard demo organization, environment, workloads, and policy.
func (m *MemoryStore) SeedDefaults() {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()

	// Default Org
	org := &models.Organization{
		ID:        "org-acme-1",
		Name:      "Acme Payments Corp",
		Slug:      "acme-payments",
		Plan:      "business",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.orgs[org.ID] = org
	m.orgSlugs[org.Slug] = org.ID

	// Default Env
	env := &models.Environment{
		ID:             "env-prod-1",
		OrganizationID: org.ID,
		Name:           "production-aws",
		TrustDomain:    "prod.acme.bastioneq",
		Description:    "Primary production hybrid cloud environment",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.envs[env.ID] = env

	// Default Workloads
	w1 := &models.Workload{
		ID:                  "wld-orders-1",
		OrganizationID:      org.ID,
		EnvironmentID:       env.ID,
		Name:                "order-service",
		SPIFFEID:            "spiffe://prod.acme.bastioneq/ns/prod/sa/order-service",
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
		SPIFFEID:            "spiffe://prod.acme.bastioneq/ns/prod/sa/payment-service",
		Status:              "active",
		ActiveConfigVersion: "v1.0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	m.workloads[w1.ID] = w1
	m.workloads[w2.ID] = w2

	// Default Policy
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
				SourceSPIFFEID:      "spiffe://prod.acme.bastioneq/ns/prod/sa/order-service",
				DestinationSPIFFEID: "spiffe://prod.acme.bastioneq/ns/prod/sa/payment-service",
				Protocol:            "http",
				Methods:             []string{"POST", "GET"},
				Paths:               []string{"/v1/charges", "/v1/refunds"},
				Action:              "ALLOW",
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.policies[pol.ID] = pol

	// Default Policy Version
	b, _ := json.Marshal(pol.Rules)
	hSum := sha256.Sum256(b)
	hashStr := hex.EncodeToString(hSum[:])

	m.policyVersions[pol.ID] = []*models.PolicyVersion{
		{
			ID:            "pol-ver-1",
			PolicyID:      pol.ID,
			Version:       1,
			Rules:         pol.Rules,
			CompiledHash:  hashStr,
			ChangeSummary: "Initial deployed baseline zero-trust policy",
			CreatedAt:     now,
		},
	}

	// Default Security Event (idempotent check)
	hasSecEvent := false
	for _, e := range m.securityEvents {
		if e.ID == "sec-ev-1" {
			hasSecEvent = true
			break
		}
	}
	if !hasSecEvent {
		m.securityEvents = append(m.securityEvents, &models.SecurityEvent{
			ID:                  "sec-ev-1",
			Timestamp:           now,
			OrganizationID:      org.ID,
			EnvironmentID:       env.ID,
			SourceIdentity:      "spiffe://prod.acme.bastioneq/ns/prod/sa/order-service",
			DestinationIdentity: "spiffe://prod.acme.bastioneq/ns/prod/sa/payment-service",
			Protocol:            "http",
			Method:              "POST",
			Path:                "/v1/charges",
			Decision:            "PERMITTED",
			Severity:            "INFO",
			PolicyID:            pol.ID,
			PolicyVersion:       1,
		})
	}

	// Default Audit Event (idempotent check)
	hasAuditEvent := false
	for _, a := range m.auditLogs {
		if a.ID == "aud-ev-1" {
			hasAuditEvent = true
			break
		}
	}
	if !hasAuditEvent {
		initPayload := map[string]interface{}{
			"policy": pol.Name,
			"status": "deployed",
		}
		pb, _ := json.Marshal(initPayload)
		pHash := sha256.Sum256(pb)
		m.auditLogs = append(m.auditLogs, &models.AuditEvent{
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
		})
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
	m.users[demoUser.ID] = demoUser
	m.userEmails[strings.ToLower(demoUser.Email)] = demoUser.ID

	// Default Org Membership
	membership := &models.OrganizationMembership{
		ID:             "mem-admin-1",
		OrganizationID: org.ID,
		UserID:         demoUser.ID,
		RoleID:         models.RoleOrgAdmin,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.memberships[org.ID+":"+demoUser.ID] = membership
}

func (m *MemoryStore) SetHealthy(healthy bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.healthy = healthy
}

func (m *MemoryStore) Ping(ctx context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.healthy {
		return errors.New("database connection refused")
	}
	return nil
}

func (m *MemoryStore) Close() error {
	return nil
}

func (m *MemoryStore) CreateUser(ctx context.Context, u *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	emailKey := strings.ToLower(strings.TrimSpace(u.Email))
	if _, exists := m.userEmails[emailKey]; exists {
		return fmt.Errorf("%w: user email '%s'", ErrAlreadyExists, u.Email)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	u.UpdatedAt = u.CreatedAt
	m.users[u.ID] = u
	m.userEmails[emailKey] = u.ID
	return nil
}

func (m *MemoryStore) GetUser(ctx context.Context, id string) (*models.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

func (m *MemoryStore) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	emailKey := strings.ToLower(strings.TrimSpace(email))
	userID, ok := m.userEmails[emailKey]
	if !ok {
		return nil, ErrNotFound
	}
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

func (m *MemoryStore) CreateOrganizationMembership(ctx context.Context, mem *models.OrganizationMembership) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := mem.OrganizationID + ":" + mem.UserID
	if _, exists := m.memberships[key]; exists {
		return fmt.Errorf("%w: user already member of organization", ErrAlreadyExists)
	}
	if mem.CreatedAt.IsZero() {
		mem.CreatedAt = time.Now().UTC()
	}
	mem.UpdatedAt = mem.CreatedAt
	m.memberships[key] = mem
	return nil
}

func (m *MemoryStore) GetOrganizationMembership(ctx context.Context, orgID, userID string) (*models.OrganizationMembership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := orgID + ":" + userID
	mem, ok := m.memberships[key]
	if !ok {
		return nil, ErrNotFound
	}
	return mem, nil
}

func (m *MemoryStore) ListUserOrganizations(ctx context.Context, userID string) ([]*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	orgs := make([]*models.Organization, 0)
	for _, mem := range m.memberships {
		if mem.UserID == userID {
			if o, ok := m.orgs[mem.OrganizationID]; ok {
				orgs = append(orgs, o)
			}
		}
	}
	return orgs, nil
}

func (m *MemoryStore) ListOrganizationMembers(ctx context.Context, orgID string) ([]*models.OrganizationMemberDetails, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	list := make([]*models.OrganizationMemberDetails, 0)
	for _, mem := range m.memberships {
		if mem.OrganizationID == orgID {
			u, ok := m.users[mem.UserID]
			if !ok {
				continue
			}
			list = append(list, &models.OrganizationMemberDetails{
				ID:             mem.ID,
				OrganizationID: mem.OrganizationID,
				UserID:         mem.UserID,
				Email:          u.Email,
				FullName:       u.FullName,
				RoleID:         mem.RoleID,
				Status:         u.Status,
				JoinedAt:       mem.CreatedAt,
			})
		}
	}
	return list, nil
}

func (m *MemoryStore) UpdateOrganizationMembershipRole(ctx context.Context, orgID, userID, newRole string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := orgID + ":" + userID
	mem, ok := m.memberships[key]
	if !ok {
		return ErrNotFound
	}
	mem.RoleID = newRole
	mem.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) DeleteOrganizationMembership(ctx context.Context, orgID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := orgID + ":" + userID
	if _, ok := m.memberships[key]; !ok {
		return ErrNotFound
	}
	delete(m.memberships, key)
	return nil
}

func (m *MemoryStore) CreateInvitation(ctx context.Context, inv *models.Invitation) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.invitations[inv.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := m.invitationTokens[inv.Token]; exists {
		return ErrAlreadyExists
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now().UTC()
	}
	inv.UpdatedAt = inv.CreatedAt
	m.invitations[inv.ID] = inv
	m.invitationTokens[inv.Token] = inv.ID
	return nil
}

func (m *MemoryStore) GetInvitation(ctx context.Context, orgID, id string) (*models.Invitation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	inv, ok := m.invitations[id]
	if !ok || inv.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	return inv, nil
}

func (m *MemoryStore) GetInvitationByToken(ctx context.Context, token string) (*models.Invitation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.invitationTokens[token]
	if !ok {
		return nil, ErrNotFound
	}
	inv, ok := m.invitations[id]
	if !ok {
		return nil, ErrNotFound
	}
	return inv, nil
}

func (m *MemoryStore) ListOrganizationInvitations(ctx context.Context, orgID string) ([]*models.Invitation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	list := make([]*models.Invitation, 0)
	for _, inv := range m.invitations {
		if inv.OrganizationID == orgID {
			list = append(list, inv)
		}
	}
	return list, nil
}

func (m *MemoryStore) UpdateInvitation(ctx context.Context, inv *models.Invitation) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.invitations[inv.ID]
	if !ok {
		return ErrNotFound
	}
	inv.UpdatedAt = time.Now().UTC()
	*existing = *inv
	return nil
}

func (m *MemoryStore) CreateOrganization(ctx context.Context, org *models.Organization) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.orgSlugs[org.Slug]; exists {
		return fmt.Errorf("%w: organization slug '%s'", ErrAlreadyExists, org.Slug)
	}
	if org.CreatedAt.IsZero() {
		org.CreatedAt = time.Now().UTC()
	}
	org.UpdatedAt = org.CreatedAt
	m.orgs[org.ID] = org
	m.orgSlugs[org.Slug] = org.ID
	return nil
}

func (m *MemoryStore) GetOrganization(ctx context.Context, id string) (*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	org, ok := m.orgs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return org, nil
}

func (m *MemoryStore) ListOrganizations(ctx context.Context) ([]*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.Organization, 0, len(m.orgs))
	for _, o := range m.orgs {
		out = append(out, o)
	}
	return out, nil
}

func (m *MemoryStore) CreateEnvironment(ctx context.Context, env *models.Environment) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.orgs[env.OrganizationID]; !ok {
		return fmt.Errorf("%w: organization does not exist", ErrNotFound)
	}

	for _, existing := range m.envs {
		if existing.OrganizationID == env.OrganizationID && existing.Name == env.Name {
			return fmt.Errorf("%w: environment name '%s' in organization", ErrAlreadyExists, env.Name)
		}
	}

	if env.CreatedAt.IsZero() {
		env.CreatedAt = time.Now().UTC()
	}
	env.UpdatedAt = env.CreatedAt
	m.envs[env.ID] = env
	return nil
}

func (m *MemoryStore) GetEnvironment(ctx context.Context, orgID, envID string) (*models.Environment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	env, ok := m.envs[envID]
	if !ok {
		return nil, ErrNotFound
	}
	if orgID != "" && env.OrganizationID != orgID {
		return nil, ErrAccessDenied
	}
	return env, nil
}

func (m *MemoryStore) ListEnvironments(ctx context.Context, orgID string) ([]*models.Environment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.Environment, 0)
	for _, e := range m.envs {
		if e.OrganizationID == orgID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *MemoryStore) UpdateEnvironment(ctx context.Context, env *models.Environment) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.envs[env.ID]
	if !ok {
		return ErrNotFound
	}
	if env.OrganizationID != "" && existing.OrganizationID != env.OrganizationID {
		return ErrAccessDenied
	}
	for _, other := range m.envs {
		if other.ID != env.ID && other.OrganizationID == existing.OrganizationID && other.Name == env.Name {
			return fmt.Errorf("%w: environment name '%s' in organization", ErrAlreadyExists, env.Name)
		}
	}
	existing.Name = env.Name
	existing.Description = env.Description
	existing.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) DeleteEnvironment(ctx context.Context, orgID, envID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	env, ok := m.envs[envID]
	if !ok {
		return ErrNotFound
	}
	if orgID != "" && env.OrganizationID != orgID {
		return ErrAccessDenied
	}
	delete(m.envs, envID)
	// Cascade delete workloads and policies in this environment
	for wID, w := range m.workloads {
		if w.EnvironmentID == envID {
			delete(m.workloads, wID)
		}
	}
	for pID, p := range m.policies {
		if p.EnvironmentID == envID {
			delete(m.policies, pID)
		}
	}
	return nil
}

func (m *MemoryStore) CreateWorkload(ctx context.Context, w *models.Workload) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	env, ok := m.envs[w.EnvironmentID]
	if !ok {
		return fmt.Errorf("%w: environment does not exist", ErrNotFound)
	}
	if env.OrganizationID != w.OrganizationID {
		return ErrAccessDenied
	}

	for _, existing := range m.workloads {
		if existing.EnvironmentID == w.EnvironmentID && existing.Name == w.Name {
			return fmt.Errorf("%w: workload '%s' in environment", ErrAlreadyExists, w.Name)
		}
	}

	if w.CreatedAt.IsZero() {
		w.CreatedAt = time.Now().UTC()
	}
	w.UpdatedAt = w.CreatedAt
	m.workloads[w.ID] = w
	return nil
}

func copyWorkload(w *models.Workload) *models.Workload {
	cp := *w
	if w.LastHeartbeat != nil {
		hb := *w.LastHeartbeat
		cp.LastHeartbeat = &hb
	}
	return &cp
}

func (m *MemoryStore) GetWorkload(ctx context.Context, orgID, workloadID string) (*models.Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	w, ok := m.workloads[workloadID]
	if !ok {
		return nil, ErrNotFound
	}
	if orgID != "" && w.OrganizationID != orgID {
		return nil, ErrAccessDenied
	}
	return copyWorkload(w), nil
}

func (m *MemoryStore) ListWorkloads(ctx context.Context, orgID, envID string) ([]*models.Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.Workload, 0)
	for _, w := range m.workloads {
		if w.OrganizationID == orgID {
			if envID == "" || w.EnvironmentID == envID {
				out = append(out, copyWorkload(w))
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) UpdateWorkload(ctx context.Context, w *models.Workload) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.workloads[w.ID]
	if !ok {
		return ErrNotFound
	}
	if w.OrganizationID != "" && existing.OrganizationID != w.OrganizationID {
		return ErrAccessDenied
	}
	w.UpdatedAt = time.Now().UTC()
	m.workloads[w.ID] = copyWorkload(w)
	return nil
}

func (m *MemoryStore) CreatePolicy(ctx context.Context, p *models.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	env, ok := m.envs[p.EnvironmentID]
	if !ok {
		return fmt.Errorf("%w: environment does not exist", ErrNotFound)
	}
	if env.OrganizationID != p.OrganizationID {
		return ErrAccessDenied
	}

	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	p.UpdatedAt = p.CreatedAt
	m.policies[p.ID] = p
	return nil
}

func (m *MemoryStore) GetPolicy(ctx context.Context, orgID, policyID string) (*models.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, ok := m.policies[policyID]
	if !ok {
		return nil, ErrNotFound
	}
	if orgID != "" && p.OrganizationID != orgID {
		return nil, ErrAccessDenied
	}
	return p, nil
}

func (m *MemoryStore) ListPolicies(ctx context.Context, orgID, envID string) ([]*models.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.Policy, 0)
	for _, p := range m.policies {
		if p.OrganizationID == orgID {
			if envID == "" || p.EnvironmentID == envID {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) UpdatePolicy(ctx context.Context, p *models.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.policies[p.ID]
	if !ok {
		return ErrNotFound
	}
	if existing.OrganizationID != p.OrganizationID {
		return ErrAccessDenied
	}

	p.UpdatedAt = time.Now().UTC()
	m.policies[p.ID] = p
	return nil
}

func (m *MemoryStore) CreatePolicyVersion(ctx context.Context, pv *models.PolicyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if pv.CreatedAt.IsZero() {
		pv.CreatedAt = time.Now().UTC()
	}
	m.policyVersions[pv.PolicyID] = append(m.policyVersions[pv.PolicyID], pv)
	return nil
}

func (m *MemoryStore) ListPolicyVersions(ctx context.Context, policyID string) ([]*models.PolicyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	versions, ok := m.policyVersions[policyID]
	if !ok {
		return []*models.PolicyVersion{}, nil
	}
	return versions, nil
}

func (m *MemoryStore) CreatePolicyDeployment(ctx context.Context, d *models.PolicyDeployment) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if d.DeployedAt.IsZero() {
		d.DeployedAt = time.Now().UTC()
	}
	m.deployments[d.ID] = d
	return nil
}

func (m *MemoryStore) GetPolicyDeployment(ctx context.Context, orgID, deploymentID string) (*models.PolicyDeployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	d, ok := m.deployments[deploymentID]
	if !ok {
		return nil, ErrNotFound
	}
	if orgID != "" && d.OrganizationID != orgID {
		return nil, ErrAccessDenied
	}
	return d, nil
}

func (m *MemoryStore) RecordAuditEvent(ctx context.Context, event *models.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	// Calculate cryptographic SHA-256 hash of payload
	b, _ := json.Marshal(event.Payload)
	h := sha256.Sum256(b)
	event.PayloadHash = hex.EncodeToString(h[:])

	m.auditLogs = append(m.auditLogs, event)
	return nil
}

func (m *MemoryStore) ListAuditEvents(ctx context.Context, orgID string, limit int) ([]*models.AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.AuditEvent, 0)
	for i := len(m.auditLogs) - 1; i >= 0; i-- {
		ev := m.auditLogs[i]
		if orgID == "" || ev.OrganizationID == orgID {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) RecordSecurityEvent(ctx context.Context, event *models.SecurityEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	m.securityEvents = append(m.securityEvents, event)
	return nil
}

func (m *MemoryStore) ListSecurityEvents(ctx context.Context, orgID string, envID string, limit int) ([]*models.SecurityEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.SecurityEvent, 0)
	for i := len(m.securityEvents) - 1; i >= 0; i-- {
		ev := m.securityEvents[i]
		if orgID == "" || ev.OrganizationID == orgID {
			if envID == "" || ev.EnvironmentID == envID {
				out = append(out, ev)
				if limit > 0 && len(out) >= limit {
					break
				}
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) GetAlertWebhook(ctx context.Context, orgID string) (*models.AlertWebhookConfig, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cfg, ok := m.alertWebhooks[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	return cfg, nil
}

func (m *MemoryStore) SaveAlertWebhook(ctx context.Context, cfg *models.AlertWebhookConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now().UTC()
	}
	m.alertWebhooks[cfg.OrganizationID] = cfg
	return nil
}
