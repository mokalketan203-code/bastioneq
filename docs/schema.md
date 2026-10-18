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
| `idempotency_records` | `idx_idempotency_expires (expires_at)` | Efficient cron eviction of expired idempotency keys. |
