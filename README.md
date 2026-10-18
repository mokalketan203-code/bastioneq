# SecureMesh: Unified Microservice Communication & Workload Protection Platform

SecureMesh is a security-first, unified microservice communication and workload protection platform designed for commercial enterprise use by multiple organizations across hybrid clouds, Kubernetes, Docker, and bare-metal/VM fleets.

SecureMesh replaces fragmented networking and cybersecurity point solutions by unifying:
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
    subgraph ControlPlane["SecureMesh Control Plane (Modular Go Architecture)"]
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
            EnvoyA["SecureMesh Sidecar (Envoy)"]
            SpireA["SPIRE Agent / Workload API"]
            AppA <-->|Localhost / UDS| EnvoyA
            EnvoyA <-->|Fetch SVID| SpireA
        end

        subgraph PodB["Workload B (e.g. Payment Service)"]
            AppB["Service B"]
            EnvoyB["SecureMesh Sidecar (Envoy)"]
            SpireB["SPIRE Agent / Workload API"]
            AppB <-->|Localhost / UDS| EnvoyB
            EnvoyB <-->|Fetch SVID| SpireB
        end

        EnvoyA ===|mTLS (X.509 SVID) + Default-Deny Policy| EnvoyB
    end

    Connector["SecureMesh Connector (Outbound TLS to Control Plane)"]
    ConfigDist -.->|Signed Config Push / Versioned ACK| Connector
    Connector -.->|Dynamic xDS Config| EnvoyA
    Connector -.->|Dynamic xDS Config| EnvoyB
```

---

## Key Differentiators & Principles

- **Zero-Trust & Verifiable Identity**: No network perimeter trust. All workload-to-workload connections are authenticated through cryptographic SPIFFE IDs (`spiffe://<trust-domain>/ns/<namespace>/sa/<serviceaccount>`) exchanged via TLS 1.3 mTLS.
- **Fail-Safe & Resilient**: Outages of the control plane do not interrupt running data-plane traffic. Envoy sidecars retain verified last-known-good policies bounded by configurable maximum freshness windows and cryptographic revocation lists.
- **Commercial Multi-Tenancy**: Designed from day one with strict tenant boundaries (`organization_id` foreign keys, RLS policies, contextual authorization scopes). A compromised or malicious tenant cannot leak, manipulate, or access another tenant's policies or telemetry.
- **No Inbound Network Hole Required**: Customer connectors initiate outbound-only TLS connections to the SecureMesh control plane, simplifying enterprise firewall approval.

---

## Repository Structure

```
securemesh/
├── cmd/
│   ├── securemesh-controlplane/ # Main control plane binary entry point
│   ├── securemesh-agent/        # Host / sidecar connector agent
│   └── securemesh-cli/          # Administrative CLI tool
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
│   ├── k8s/                     # Helm chart / Kubernetes manifests
│   └── terraform/               # AWS production infrastructure (ECS Fargate, RDS, KMS)
├── web/                         # React/TypeScript customer administrative dashboard
├── go.mod
└── go.sum
```
