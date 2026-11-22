# SecureMesh v1.0.0 Architecture & Operational Guide

SecureMesh is an enterprise-grade, cryptographically validated Zero-Trust Service Mesh Control Plane and Security Governance Platform.

---

## 1. System Architecture

```
                       ┌──────────────────────────────────────────────────┐
                       │               Kubernetes / Ingress               │
                       └─────────────────────────┬────────────────────────┘
                                                 │
                                 ┌───────────────┴───────────────┐
                                 │                               │
                                 ▼                               ▼
                     ┌───────────────────────┐       ┌───────────────────────┐
                     │ SecureMesh Dashboard  │       │ SecureMesh Control Pl.│
                     │  (Vite + React 18)    │──────▶│   (Go 1.24 + Chi/Mux) │
                     └───────────────────────┘       └───────────┬───────────┘
                                                                 │
                                 ┌───────────────────────────────┼───────────────────────────────┐
                                 ▼                               ▼                               ▼
                     ┌───────────────────────┐       ┌───────────────────────┐       ┌───────────────────────┐
                     │  PostgreSQL 15 Store  │       │  SPIFFE ID Registrar  │       │  Envoy xDS Compiler   │
                     │ (Tamper-Proof Ledger) │       │  (RFC 1123 Validation)│       │  (v3 LDS/RDS/CDS/EDS) │
                     └───────────────────────┘       └───────────────────────┘       └───────────────────────┘
                                                                 ▲
                                                                 │ Heartbeats & Attestation
                                                     ┌───────────┴───────────┐
                                                     │   SecureMesh Agent    │
                                                     │ (Workload Node Daemon)│
                                                     └───────────────────────┘
```

---

## 2. Six Core Enterprise Roles

SecureMesh implements strict separation of duties, four-eyes policy gates, and principle of least privilege:

1. **Org Owner (`org_owner`)**:
   - Complete tenant authority, billing administration, account transfer. Protected by **Last Owner Protection** (cannot delete or demote the last remaining owner).
2. **Org Admin (`org_admin`)**:
   - User invitation lifecycle (7-day expiring tokens), team roster assignments, workload permission provisioning.
3. **Platform Admin (`platform_admin`)**:
   - Environment infrastructure provisioning (Production, Staging, Dev), trust domain enforcement (`*.cybercorp.internal`), cluster liveness/readiness probe orchestration (`/healthz`, `/readyz`).
4. **Security Admin (`security_admin`)**:
   - Zero-Trust policy authoring, threat stream monitoring, SIEM webhook forwarding, Envoy xDS rule compilation.
5. **Policy Approver (`policy_approver`)**:
   - Four-Eyes separation of duties gatekeeper. Reviews proposed policies, inspects xDS diffs, and authorizes production deployment or targeted rollbacks.
6. **Auditor (`auditor`)**:
   - Compliance reviewer. Validates SHA-256 cryptographic hash-chains across all system events and exports tamper-proof audit trails (JSON/CSV).

---

## 3. Deployment Instructions

### Local / Single-Host Deployment (Docker Compose)
```bash
# 1. Initialize environment
cp .env.example .env

# 2. Deploy infrastructure (Postgres 15, Control Plane, Dashboard, Agent)
./scripts/deploy.sh
# Or on Windows:
.\scripts\deploy.ps1
```

### Production Kubernetes Deployment (Helm)
```bash
# 1. Install the Helm Chart
helm install securemesh ./deployments/helm/securemesh \
  --namespace securemesh-system \
  --create-namespace \
  --values ./deployments/helm/securemesh/values.yaml

# 2. Verify rollout
kubectl rollout status deployment/securemesh-controlplane -n securemesh-system
kubectl rollout status deployment/securemesh-dashboard -n securemesh-system
```

---

## 4. API Endpoints Reference

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Process liveness probe | Public |
| `GET` | `/readyz` | Database & migration readiness probe | Public |
| `POST` | `/v1/auth/register` | Tenant registration (issues Org Owner token) | Public |
| `POST` | `/v1/auth/login` | User authentication | Public |
| `POST` | `/v1/environments` | Create isolated environment with trust domain | `platform_admin`, `org_admin` |
| `POST` | `/v1/workloads` | Register workload with SPIFFE ID | `platform_admin`, `org_admin` |
| `POST` | `/v1/policies` | Create Zero-Trust policy | `security_admin`, `org_owner` |
| `POST` | `/v1/policies/{id}/compile` | Compile policy to Envoy xDS Filter JSON | `security_admin`, `policy_approver` |
| `POST` | `/v1/policies/{id}/rollback` | Four-eyes targeted version rollback | `policy_approver`, `org_owner` |
| `GET` | `/v1/security/stats` | Live decision telemetry metrics | `security_admin`, `auditor` |
| `GET` | `/v1/audit-events/export` | Cryptographic SHA-256 audit log export | `auditor`, `org_owner` |
