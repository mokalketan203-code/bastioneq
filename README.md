# BastionEQ: Unified Microservice Communication & Workload Protection Platform

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![CI Pipeline](https://github.com/mokalketan203-code/bastioneq/actions/workflows/ci.yml/badge.svg)](https://github.com/mokalketan203-code/bastioneq/actions/workflows/ci.yml)
[![Security Policy](https://img.shields.io/badge/Security-Policy-green.svg)](SECURITY.md)

BastionEQ is an open-source, security-first microservice communication and workload protection platform designed for multi-tenant enterprise use across hybrid clouds, Kubernetes, Docker, and bare-metal/VM fleets.

BastionEQ replaces fragmented networking and cybersecurity point solutions by unifying:
1. **Cryptographic Workload Identity & Attestation** (SPIFFE/SPIRE standard).
2. **Mutual TLS (mTLS) & Traffic Management** (Envoy Proxy data-plane).
3. **Default-Deny Authorization & Policy Lifecycle** (declarative policy engine with staged rollouts, dry-run simulation, and instant rollback).
4. **Tenant Isolation & Multi-Organization Control Plane** (row-level tenancy, granular RBAC, quotas, customer connectors).
5. **Security Audit & Operational Observability** (OpenTelemetry traces, Prometheus metrics, tamper-resistant audit logs).
6. **Commercial SaaS & Self-Hosted Portability** (modular Go control plane, offline license validation, cloud connector architecture).

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph ControlPlane["BastionEQ Control Plane (Modular Go Architecture)"]
        direction TB
        API["REST & Management API (HTTPS /v1)"]
        AuthModule["RBAC & Tenant Engine (Organizations, Memberships, Scopes)"]
        PolicyModule["Policy Compiler & Versioning Engine"]
        WorkloadReg["Workload Inventory & Attestation Registry"]
        ConfigDist["Authenticated Config Distribution (xDS / Long-poll / gRPC)"]
        AuditEngine["Tamper-Resistant Audit & Security Telemetry"]
        LicenseModule["Licensing & Quotas Engine (SaaS / Self-Hosted)"]
        
        API --> AuthModule
        API --> PolicyModule
        API --> WorkloadReg
        API --> LicenseModule
        PolicyModule --> ConfigDist
        API --> AuditEngine
    end

    subgraph Storage["Persistence & Key Management"]
        DB[(PostgreSQL\nRow-Level Tenant Isolation)]
        KMS["AWS KMS / Vault / Local AES-256-GCM"]
        ObjectStore["S3 / Durable Audit Export"]
    end

    ControlPlane --> Storage

    subgraph DataPlane["Customer Workload Data Plane (Hybrid / K8s / VMs / Docker)"]
        subgraph PodA["Workload A (e.g. Order Service)"]
            AppA["Service A"]
            EnvoyA["BastionEQ Sidecar (Envoy)"]
            SpireA["SPIRE Agent / Workload API"]
            AppA <-->|Localhost / UDS| EnvoyA
            EnvoyA <-->|Fetch SVID| SpireA
        end

        subgraph PodB["Workload B (e.g. Payment Service)"]
            AppB["Service B"]
            EnvoyB["BastionEQ Sidecar (Envoy)"]
            SpireB["SPIRE Agent / Workload API"]
            AppB <-->|Localhost / UDS| EnvoyB
            EnvoyB <-->|Fetch SVID| SpireB
        end

        EnvoyA ===|mTLS (X.509 SVID) + Default-Deny Policy| EnvoyB
    end

    Connector["BastionEQ Connector (Outbound TLS to Control Plane)"]
    ConfigDist -.->|Signed Config Push / Versioned ACK| Connector
    Connector -.->|Dynamic xDS Config| EnvoyA
    Connector -.->|Dynamic xDS Config| EnvoyB
```

---

## Key Differentiators & Principles

- **Zero-Trust & Verifiable Identity**: No network perimeter trust. All workload-to-workload connections are authenticated through cryptographic SPIFFE IDs (`spiffe://<trust-domain>/ns/<namespace>/sa/<serviceaccount>`) exchanged via TLS 1.3 mTLS.
- **Fail-Safe & Resilient**: Outages of the control plane do not interrupt running data-plane traffic. Envoy sidecars retain verified last-known-good policies bounded by configurable maximum freshness windows and cryptographic revocation lists.
- **Commercial Multi-Tenancy**: Designed from day one with strict tenant boundaries (`organization_id` foreign keys, RLS policies, contextual authorization scopes). A compromised or malicious tenant cannot leak, manipulate, or access another tenant's policies or telemetry.
- **No Inbound Network Hole Required**: Customer connectors initiate outbound-only TLS connections to the BastionEQ control plane, simplifying enterprise firewall approval.

---

## Repository Structure

```
bastioneq/
├── cmd/
│   ├── bastioneq-controlplane/ # Main control plane binary entry point
│   ├── bastioneq-agent/        # Host / sidecar connector agent
│   └── bastioneq-cli/          # Administrative CLI tool
├── internal/
│   ├── api/                     # REST API routing, OpenAPI validation, handlers, middleware
│   ├── auth/                    # Tenant context, session auth, RBAC permissions
│   ├── config/                  # Configuration loader with safe defaults & validation
│   ├── database/                # PostgreSQL connection pooling, migrations, RLS setup
│   ├── models/                  # Core domain models (Tenant, Workload, Policy, Audit, etc.)
│   ├── policy/                  # Policy compiler, conflict detector, validator, simulator
│   ├── spiffe/                  # SPIFFE/SPIRE workload attestation & identity mapper
│   ├── envoy/                   # Envoy dynamic configuration & xDS translation
│   ├── audit/                   # Tamper-resistant audit logging & redaction
│   ├── telemetry/              # OpenTelemetry metrics & traces instrumentation
│   └── licensing/              # Commercial plans, quotas, offline license validation
├── api/
│   └── openapi.yaml             # Complete OpenAPI 3.1 specification for /v1 APIs
├── migrations/                  # Versioned SQL migrations for PostgreSQL
├── docs/                        # Comprehensive architectural, security, and ops manuals
│   ├── architecture.md
│   ├── threat-model.md
│   ├── trust-boundaries.md
│   ├── security-model.md
│   ├── policy-model.md
│   ├── operations.md
│   └── backlog.md
├── deployments/
│   ├── docker-compose/          # Self-contained local stack
│   ├── helm/bastioneq/         # Production Helm chart (PostgreSQL, Control Plane, Dashboard, Agent)
│   ├── k8s/                     # Standalone Kubernetes manifests
│   └── terraform/               # AWS production infrastructure (ECS Fargate, RDS, KMS)
├── web/                         # React/TypeScript customer administrative dashboard
├── go.mod
└── go.sum
```

---

## Quickstart & Deployment

### 1. Docker Compose (Full Stack)

To run the complete production-ready stack (PostgreSQL, Control Plane, Dashboard, and Node Agent) locally:

```bash
# Clone the repository
git clone https://github.com/mokalketan203-code/bastioneq.git
cd bastioneq

# Copy the environment template
cp .env.example .env

# Spin up all containers
docker compose up -d

# Verify service health
curl -f http://localhost:8080/healthz
curl -f http://localhost:8080/readyz
```

- **Dashboard UI**: `http://localhost:3000`
- **Control Plane API**: `http://localhost:8080`
- **Default Seeded Admin**:
  - **Email**: `admin@acme.com`
  - **Password**: `admin123`
  - **Role**: `org_admin` / `org_owner`

---

### 2. Kubernetes Deployment via Helm

BastionEQ includes a complete, enterprise-grade Helm chart with non-root security profiles (UID `10001`), in-cluster PostgreSQL `StatefulSet` with persistent volume storage, liveness/readiness probes, and Envoy agent sidecars:

```bash
# Ensure Kubernetes cluster is connected
kubectl cluster-info

# Install or upgrade BastionEQ in a dedicated namespace
helm upgrade --install bastioneq deployments/helm/bastioneq \
  --namespace bastioneq \
  --create-namespace

# Check rollout status
kubectl get pods -n bastioneq -w
```

#### Accessing Services in Kubernetes:
```bash
# Port-forward the Dashboard
kubectl port-forward -n bastioneq svc/bastioneq-dashboard 3000:80

# Port-forward the Control Plane
kubectl port-forward -n bastioneq svc/bastioneq-controlplane 8080:8080
```

---

### 3. Local Development from Source

#### Prerequisites
- Go 1.27+
- Node.js 20+ & npm

```bash
# Terminal 1: Start the Control Plane (in-memory mode for fast development)
export BASTIONEQ_ENV="development"
export BASTIONEQ_SERVER_PORT="8080"
export BASTIONEQ_DB_BACKEND="memory"
go run ./cmd/bastioneq-controlplane

# Terminal 2: Start the Web Dashboard
cd web
npm install
npm run dev
```

Visit `http://localhost:3000` to interact with the live dashboard.

---

## Operator CLI (`bastioneq-cli`)

The repository includes a dedicated operations CLI tool for security audits, policy management, and dry-run traffic simulation:

```bash
# Build the CLI
go build -o bastioneq-cli ./cmd/bastioneq-cli

# 1. Check Control Plane & Database Health
./bastioneq-cli --url http://localhost:8080 health

# 2. Authenticate
TOKEN=$(curl -s -X POST http://localhost:8080/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@acme.com","password":"admin123"}' | jq -r .access_token)

# 3. List Workloads
./bastioneq-cli --url http://localhost:8080 --token $TOKEN workloads list

# 4. List Active Policies
./bastioneq-cli --url http://localhost:8080 --token $TOKEN policies list

# 5. Run Live Zero-Trust Traffic Simulation
./bastioneq-cli --url http://localhost:8080 --token $TOKEN policies simulate <policy-id> \
  --source "spiffe://prod.acme.bastioneq/ns/prod/sa/order-service" \
  --dest "spiffe://prod.acme.bastioneq/ns/prod/sa/payment-service" \
  --method "POST" \
  --path "/v1/charges"
```

---

## Environment Variables Reference

| Variable | Default | Description |
|---|---|---|
| `BASTIONEQ_ENV` | `staging` | Environment mode: `production`, `staging`, or `development`. |
| `BASTIONEQ_SERVER_PORT` | `8080` | Port for the HTTP/REST control plane listener. |
| `BASTIONEQ_DB_BACKEND` | `postgres` | Persistence store: `postgres` or `memory`. |
| `BASTIONEQ_DB_HOST` | `postgres` | PostgreSQL hostname or IP address. |
| `BASTIONEQ_DB_PORT` | `5432` | PostgreSQL port. |
| `BASTIONEQ_DB_NAME` | `bastioneq` | Database name. |
| `BASTIONEQ_DB_USER` | `bastioneq_admin` | Database username. |
| `BASTIONEQ_DB_PASSWORD` | - | Database user password. |
| `BASTIONEQ_DB_SSLMODE` | `disable` | PostgreSQL SSL mode: `require`, `verify-full`, or `disable`. |
| `BASTIONEQ_DATABASE_URL` | - | Optional full PostgreSQL connection URI (e.g., Neon/RDS `?sslmode=require`). |
| `PORT` | `8080` | PaaS fallback HTTP listener port when `BASTIONEQ_SERVER_PORT` is unset. |
| `BASTIONEQ_SEED_DEFAULTS` | `true` | Automatically seed demo tenant, admin, and initial policies on fresh startup. |
| `BASTIONEQ_JWT_SECRET` | - | Cryptographic HMAC-SHA256 secret key for signing session tokens (min 32 chars). |
| `BASTIONEQ_CORS_ALLOWED_ORIGINS` | - | Comma-separated list of trusted CORS web origins. |
| `BASTIONEQ_LOG_LEVEL` | `info` | Structured logging verbosity: `debug`, `info`, `warn`, `error`. |

---

## Security & Verification Guarantees

1. **Cryptographic Audit Chain**:
   Every policy mutation, workload attestation, and administrative login is recorded with SHA-256 payload hashing and cryptographic chaining to detect tamper attempts. Integrity can be verified on-demand via `GET /v1/audit-events/verify` or the Web Dashboard.
2. **Zero-Trust Default Deny**:
   All communication paths without an explicit `ALLOW` rule are denied by default with detailed explanatory diagnostic logging.
3. **Strict Peer Verification**:
   Workloads present X.509 SVIDs over TLS 1.3. SAN URI matchers validate trust domains (`spiffe://prod.acme.bastioneq/*`) before traffic is passed to the application.
4. **Least-Privilege Containerization**:
   All container images run under non-root service accounts (`UID 10001:10001`) with read-only root filesystems and dropped Linux capabilities.

---

## Testing & Quality Assurance

```bash
# Run all Go unit and integration tests with race detection
go test -race -v ./...

# Build and typecheck the frontend
cd web && npm run build

# Lint Helm charts
helm lint deployments/helm/bastioneq
```

---

## Contributing, Security & License

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, PR checks, and coding guidelines.
- **Security Policy**: Please report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- **License**: Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for full details.

