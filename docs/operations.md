# BastionEQ Operations & SRE Runbook

## 1. Health & Readiness Observability
The BastionEQ control plane exposes standard health endpoints:
- **`GET /healthz`** (Liveness Probe):
  - Returns HTTP 200 OK as long as the Go runtime event loop is executing.
  - Used by Kubernetes kubelet or AWS ALB to determine whether a process restart is required.
- **`GET /readyz`** (Readiness Probe):
  - Actively validates backend dependencies (PostgreSQL connection pool ping and KMS availability).
  - Returns HTTP 503 Service Unavailable if the database is unreachable, removing the instance from the ingress traffic pool without killing the process.

---

## 2. Standard Prometheus Metrics
BastionEQ emits OpenTelemetry metrics compatible with Prometheus scrapers on `/metrics`:

| Metric Name | Type | Description |
|---|---|---|
| `bastioneq_http_requests_total` | Counter | Total HTTP requests handled labeled by `method`, `path`, and `status`. |
| `bastioneq_http_request_duration_seconds` | Histogram | Request latency percentiles (p50, p95, p99). |
| `bastioneq_policy_evaluations_total` | Counter | Total policy decisions labeled by `decision` (`PERMITTED`, `DENIED_DEFAULT`, `DENIED_EXPLICIT`). |
| `bastioneq_policy_rollouts_total` | Counter | Total policy deployments and rollbacks labeled by `status`. |
| `bastioneq_db_connection_pool_open` | Gauge | Active PostgreSQL connections in the pool. |
| `bastioneq_spiffe_cert_expiration_seconds` | Gauge | Minimum remaining validity duration across active workload SVIDs. |

---

## 3. High-Priority Alerting Rules

```yaml
groups:
  - name: bastioneq-alerts
    rules:
      - alert: BastionEQDatabaseDisconnected
        expr: bastioneq_readyz_status == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "BastionEQ Control Plane cannot reach PostgreSQL database"
          runbook_url: "https://docs.bastioneq.internal/ops/db-recovery"

      - alert: BastionEQHighAuthorizationDenialSpike
        expr: rate(bastioneq_policy_evaluations_total{decision=~"DENIED_.*"}[5m]) > 50
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Sudden spike in policy authorization denials detected; investigate possible misconfiguration or lateral movement attempt."
```

---

## 4. Disaster Recovery & Database Backup Procedures

### 4.1 Scheduled Logical Backup
BastionEQ state is fully persisted in PostgreSQL with row-level security. Run periodic dumps:

```bash
# Automated Daily Backup Script
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="/backups/bastioneq_pg_${TIMESTAMP}.sql.gz"

pg_dump -h "${BASTIONEQ_DB_HOST}" \
        -p "${BASTIONEQ_DB_PORT}" \
        -U "${BASTIONEQ_DB_USER}" \
        -d "${BASTIONEQ_DB_NAME}" \
        --clean --if-exists --no-owner --no-privileges \
        | gzip -9 > "${BACKUP_FILE}"
```

### 4.2 Disaster Restoration Runbook
To restore a backup into a fresh PostgreSQL instance:

```bash
# 1. Terminate active control plane connections
kubectl scale deployment -n bastioneq bastioneq-controlplane --replicas=0

# 2. Restore database schema and data
gunzip -c /backups/bastioneq_pg_20261130.sql.gz | psql -h "${BASTIONEQ_DB_HOST}" -U "${BASTIONEQ_DB_USER}" -d "${BASTIONEQ_DB_NAME}"

# 3. Verify Row-Level Security Policies
psql -h "${BASTIONEQ_DB_HOST}" -U "${BASTIONEQ_DB_USER}" -d "${BASTIONEQ_DB_NAME}" -c \
  "SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public';"

# 4. Verify Cryptographic Audit Ledger Integrity
# After scaling back up:
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/v1/audit-events/verify

# 5. Restore control plane replicas
kubectl scale deployment -n bastioneq bastioneq-controlplane --replicas=2
```

---

## 5. Zero-Downtime Rolling Upgrades & Policy Rollback

### 5.1 Rolling Update Procedure (Helm)
```bash
# 1. Validate changes
helm diff upgrade bastioneq deployments/helm/bastioneq -n bastioneq

# 2. Apply rolling update
helm upgrade bastioneq deployments/helm/bastioneq -n bastioneq

# 3. Monitor rollout
kubectl rollout status deployment/bastioneq-controlplane -n bastioneq --timeout=120s
```

### 5.2 Emergency Policy Rollback Runbook
If an erroneous policy deployment causes unintended service disruption:

```bash
# 1. Locate affected policy ID
./bastioneq-cli --url http://localhost:8080 --token $TOKEN policies list

# 2. Roll back policy to previous version instantly via API
curl -X POST "http://localhost:8080/v1/policies/${POLICY_ID}/rollback" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Emergency rollback due to false positive traffic block"}'

# 3. Verify Envoy sidecars receive updated configuration
./bastioneq-cli --url http://localhost:8080 --token $TOKEN workloads list
```

---

## 6. Secret Rotation Runbook

### 6.1 JWT Signing Key Rotation
1. Deploy new secret containing the updated `BASTIONEQ_JWT_SECRET` (minimum 32 characters).
2. Existing active sessions will expire gracefully based on their `exp` timestamp, or users will re-authenticate against SSO/OIDC.
3. Node agents verify new JWT tokens issued by the rotated key.

### 6.2 PostgreSQL Password Rotation
1. Update database credentials in PostgreSQL:
   ```sql
   ALTER USER bastioneq_admin WITH PASSWORD 'new_high_entropy_password_32_chars';
   ```
2. Update the Kubernetes Secret or Helm values:
   ```bash
   kubectl create secret generic bastioneq-secret -n bastioneq \
     --from-literal=postgres-password='new_high_entropy_password_32_chars' \
     --dry-run=client -o yaml | kubectl apply -f -
   ```
3. Perform a rolling restart of the control plane:
   ```bash
   kubectl rollout restart deployment/bastioneq-controlplane -n bastioneq
   ```

---

## 7. Troubleshooting Common Incident Scenarios

| Symptom | Diagnostic Step | Immediate Mitigation |
|---|---|---|
| **Control Plane Pod in CrashLoopBackOff** | `kubectl logs -n bastioneq -l app.kubernetes.io/name=controlplane` | Check if PostgreSQL is accepting connections; verify `BASTIONEQ_DB_SSLMODE` matches database TLS capabilities. |
| **Envoy Sidecar Access Denied (HTTP 403)** | `./bastioneq-cli policies simulate <id> --source ... --dest ...` | Check if source workload SPIFFE ID matches policy rule and environment approved trust domain. |
| **Audit Ledger Verification Reports Tampering** | `curl http://localhost:8080/v1/audit-events/verify` | Inspect audit event ID flagged with `hash_verified=false` to detect unauthorized SQL mutations. |
