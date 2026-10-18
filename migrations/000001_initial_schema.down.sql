-- Revert initial schema
DROP TABLE IF EXISTS idempotency_records;
DROP TABLE IF EXISTS licenses;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS connectors;
DROP TABLE IF EXISTS policy_deployments;
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS workload_identity_bindings;
DROP TABLE IF EXISTS workloads;
DROP TABLE IF EXISTS environments;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS organization_memberships;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS organizations;
