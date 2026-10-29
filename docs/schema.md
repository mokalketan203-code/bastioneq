# SecureMesh Database Schema & Tenant Isolation Architecture

## 1. Overview
SecureMesh relies on PostgreSQL as its primary source of truth for all control plane metadata. The database architecture is designed with the following security invariants:
1. **Strict Multi-Tenancy**: Every tenant-owned resource contains an explicit foreign key to `organizations(id)`.
2. **Cascading Safety**: Deletion of an organization safely purges tenant-owned workloads, policies, and deployments via `ON DELETE CASCADE`.
3. **Immutable Audit Ledger**: The `audit_events` table is append-only. Application connection pools are granted only `INSERT` and `SELECT` permissions, strictly forbidding `UPDATE` and `DELETE`.
4. **Row-Level Security (RLS)**: Enforces organizational boundaries at the database engine level, defending against application-level IDOR defects.

---

## 2. Row-Level Security (RLS) Implementation
In production environments, Row-Level Security is enabled across all tenant-scoped tables:

```sql
-- Enable RLS on environments table
ALTER TABLE environments ENABLE ROW LEVEL SECURITY;

-- Policy ensuring queries only return rows matching current tenant session variable
CREATE POLICY tenant_isolation_environments ON environments
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);
```

When an HTTP request enters the SecureMesh API, the tenant authentication middleware validates the caller's JWT/API key and sets the transaction-local variable:
```sql
SET LOCAL app.current_org_id = 'e57922dc-9df0-4bfa-a384-cbdaee880cf5';
```
Even if a raw SQL query omits `WHERE organization_id = ...`, PostgreSQL filters rows automatically to the caller's tenant.

---

## 3. Entity Relationships Summary

```mermaid
erDiagram
    ORGANIZATION ||--o{ USER_MEMBERSHIP : has
    USER ||--o{ USER_MEMBERSHIP : belongs_to
    ROLE ||--o{ USER_MEMBERSHIP : assigns
    ORGANIZATION ||--o{ ENVIRONMENT : contains
    ENVIRONMENT ||--o{ WORKLOAD : runs
    WORKLOAD ||--o{ WORKLOAD_IDENTITY_BINDING : binds
    ENVIRONMENT ||--o{ POLICY : configures
    POLICY ||--o{ POLICY_VERSION : versions
    POLICY ||--o{ POLICY_DEPLOYMENT : deploys
    ENVIRONMENT ||--o{ CONNECTOR : connects
    ORGANIZATION ||--o{ AUDIT_EVENT : logs
    ORGANIZATION ||--|| SUBSCRIPTION : pays
    ORGANIZATION ||--o{ LICENSE : validates
```

---

## 4. Indexing & Query Optimization Strategy

| Table | Index Definition | Access Pattern Optimized |
|---|---|---|
| `organization_memberships` | `idx_org_memberships_user (user_id)` | Fast lookup of user's active organizations during login. |
| `environments` | `idx_environments_org (organization_id)` | Listing environments within a tenant. |
| `workloads` | `idx_workloads_env (environment_id)` | Fleet inventory queries per environment. |
| `workloads` | `idx_workloads_spiffe (spiffe_id)` | O(1) SPIFFE ID lookup during policy translation. |
| `policies` | `idx_policies_org_env (organization_id, environment_id)` | Policy evaluation and compilation queries. |
| `policy_versions` | `idx_policy_versions_policy (policy_id)` | History, diff inspection, and version rollback. |
| `audit_events` | `idx_audit_events_org_time (organization_id, timestamp DESC)` | Reverse-chronological audit inspection and SIEM export. |
| `security_events` | `idx_security_events_org_env_time (organization_id, environment_id, timestamp DESC)` | Real-time security telemetry & authorization alerts. |
| `idempotency_records` | `idx_idempotency_expires (expires_at)` | Efficient cron eviction of expired idempotency keys. |

---

## 5. PostgreSQL Persistence Adapter & Operations

### 5.1 Storage Backend Selection
SecureMesh supports two storage backends via `SECUREMESH_STORAGE_BACKEND`:
- **`memory`** (Default in development): Thread-safe in-memory store initialized with deterministic demo data for offline development, ephemeral CI environments, and unit testing.
- **`postgres`** (Mandatory in production): Durable PostgreSQL relational storage using connection pooling, parameterized queries, and atomic multi-step transactions.

To run with PostgreSQL:
```bash
export SECUREMESH_STORAGE_BACKEND=postgres
export SECUREMESH_DB_HOST=127.0.0.1
export SECUREMESH_DB_PORT=5432
export SECUREMESH_DB_NAME=securemesh
export SECUREMESH_DB_USER=securemesh_app
export SECUREMESH_DB_PASSWORD="your-strong-db-password"
export SECUREMESH_DB_SSLMODE=verify-full
```

### 5.2 Database Setup & Least-Privilege Permissions
Create the database and application user in PostgreSQL:
```sql
CREATE DATABASE securemesh;
CREATE USER securemesh_app WITH ENCRYPTED PASSWORD 'your-strong-db-password';
GRANT CONNECT ON DATABASE securemesh TO securemesh_app;
\c securemesh
GRANT USAGE ON SCHEMA public TO securemesh_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO securemesh_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO securemesh_app;
-- Restrict audit_events to append-only (revoke UPDATE and DELETE)
REVOKE UPDATE, DELETE ON audit_events FROM securemesh_app;
```

### 5.3 Automated Schema Migrations
The PostgreSQL adapter executes versioned migrations automatically on startup:
- `000001_initial_schema.up.sql`: Core relational tables, organizations, environments, workloads, policies, policy versions, and audit log.
- `000002_security_events.up.sql`: Security events telemetry table and indexing.

Applied migrations are tracked in the `schema_migrations` table. Migrations are idempotent and run within explicit transactions.

### 5.4 Database Integration Testing
Unit tests run offline without external dependencies. To execute the live database integration suite against a dedicated test database:
```bash
export SECUREMESH_TEST_DB_HOST=127.0.0.1
export SECUREMESH_TEST_DB_NAME=securemesh_test
export SECUREMESH_TEST_DB_USER=postgres
export SECUREMESH_TEST_DB_PASSWORD="test-password"
go test -v ./internal/database
```
When no PostgreSQL instance is reachable on `127.0.0.1:5432`, the live integration suite reports a clean `SKIP` status while all unit tests execute and pass.
