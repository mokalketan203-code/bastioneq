package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/securemesh/securemesh/internal/models"
)

var (
	ErrNotFound       = errors.New("resource not found")
	ErrAlreadyExists  = errors.New("resource already exists")
	ErrAccessDenied   = errors.New("cross-tenant access denied")
	ErrInvalidPayload = errors.New("invalid payload")
)

// Store defines all data persistence operations required by the SecureMesh Control Plane.
type Store interface {
	Ping(ctx context.Context) error

	// Organizations
	CreateOrganization(ctx context.Context, org *models.Organization) error
	GetOrganization(ctx context.Context, id string) (*models.Organization, error)
	ListOrganizations(ctx context.Context) ([]*models.Organization, error)

	// Environments
	CreateEnvironment(ctx context.Context, env *models.Environment) error
	GetEnvironment(ctx context.Context, orgID, envID string) (*models.Environment, error)
	ListEnvironments(ctx context.Context, orgID string) ([]*models.Environment, error)

	// Workloads
	CreateWorkload(ctx context.Context, w *models.Workload) error
	GetWorkload(ctx context.Context, orgID, workloadID string) (*models.Workload, error)
	ListWorkloads(ctx context.Context, orgID, envID string) ([]*models.Workload, error)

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
}

// MemoryStore is an in-memory, thread-safe implementation of Store for development and testing.
type MemoryStore struct {
	mu             sync.RWMutex
	orgs           map[string]*models.Organization
	orgSlugs       map[string]string // slug -> id
	envs           map[string]*models.Environment
	workloads      map[string]*models.Workload
	policies       map[string]*models.Policy
	policyVersions map[string][]*models.PolicyVersion
	deployments    map[string]*models.PolicyDeployment
	auditLogs      []*models.AuditEvent
	securityEvents []*models.SecurityEvent
	healthy        bool
}

// NewMemoryStore creates a clean in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		orgs:           make(map[string]*models.Organization),
		orgSlugs:       make(map[string]string),
		envs:           make(map[string]*models.Environment),
		workloads:      make(map[string]*models.Workload),
		policies:       make(map[string]*models.Policy),
		policyVersions: make(map[string][]*models.PolicyVersion),
		deployments:    make(map[string]*models.PolicyDeployment),
		auditLogs:      make([]*models.AuditEvent, 0),
		securityEvents: make([]*models.SecurityEvent, 0),
		healthy:        true,
	}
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
	if env.OrganizationID != orgID {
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

func (m *MemoryStore) GetWorkload(ctx context.Context, orgID, workloadID string) (*models.Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	w, ok := m.workloads[workloadID]
	if !ok {
		return nil, ErrNotFound
	}
	if w.OrganizationID != orgID {
		return nil, ErrAccessDenied
	}
	return w, nil
}

func (m *MemoryStore) ListWorkloads(ctx context.Context, orgID, envID string) ([]*models.Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*models.Workload, 0)
	for _, w := range m.workloads {
		if w.OrganizationID == orgID {
			if envID == "" || w.EnvironmentID == envID {
				out = append(out, w)
			}
		}
	}
	return out, nil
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
	if p.OrganizationID != orgID {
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
	if d.OrganizationID != orgID {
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
