# SecureMesh Operations & SRE Runbook

## 1. Health & Readiness Observability
The SecureMesh control plane exposes standard health endpoints:
- **`GET /healthz`** (Liveness Probe):
  - Returns HTTP 200 OK as long as the Go runtime event loop is executing.
  - Used by Kubernetes kubelet or AWS ALB to determine whether a process restart is required.
- **`GET /readyz`** (Readiness Probe):
  - Actively validates backend dependencies (PostgreSQL connection pool ping and KMS availability).
  - Returns HTTP 503 Service Unavailable if the database is unreachable, removing the instance from the ingress traffic pool without killing the process.

---

## 2. Standard Prometheus Metrics
SecureMesh emits OpenTelemetry metrics compatible with Prometheus scrapers on `/metrics`:

| Metric Name | Type | Description |
|---|---|---|
| `securemesh_http_requests_total` | Counter | Total HTTP requests handled labeled by `method`, `path`, and `status`. |
| `securemesh_http_request_duration_seconds` | Histogram | Request latency percentiles (p50, p95, p99). |
| `securemesh_policy_evaluations_total` | Counter | Total policy decisions labeled by `decision` (`PERMITTED`, `DENIED_DEFAULT`, `DENIED_EXPLICIT`). |
| `securemesh_policy_rollouts_total` | Counter | Total policy deployments and rollbacks labeled by `status`. |
| `securemesh_db_connection_pool_open` | Gauge | Active PostgreSQL connections in the pool. |
| `securemesh_spiffe_cert_expiration_seconds` | Gauge | Minimum remaining validity duration across active workload SVIDs. |

---

## 3. High-Priority Alerting Rules

```yaml
groups:
  - name: securemesh-alerts
    rules:
      - alert: SecureMeshDatabaseDisconnected
        expr: securemesh_readyz_status == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "SecureMesh Control Plane cannot reach PostgreSQL database"
          runbook_url: "https://docs.securemesh.internal/ops/db-recovery"

      - alert: SecureMeshHighAuthorizationDenialSpike
        expr: rate(securemesh_policy_evaluations_total{decision=~"DENIED_.*"}[5m]) > 50
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Sudden spike in policy authorization denials detected; investigate possible misconfiguration or lateral movement attempt."
```
