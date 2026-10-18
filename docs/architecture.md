# SecureMesh Production Architecture Specification

## 1. Executive Summary & Commercial Vision
Modern enterprise microservice architectures are burdened by a fragmented mosaic of point tools: service meshes with high operational overhead, static certificate managers, detached API gateways, and disparate network security appliances. 

**SecureMesh** delivers a unified, security-first workload communication and policy enforcement platform. Built around verifiable workload identity (SPIFFE), standardized proxying (Envoy), declarative policy compilation, and strict multi-tenancy, SecureMesh provides:
- **Zero-Trust Communication**: Mutual TLS 1.3 with cryptographic workload identities.
- **Fail-Safe Operation**: Resilient data planes that enforce validated policies offline if the control plane is temporarily unreachable.
- **Unified Policy Lifecycle**: Drafts, syntax & semantic validation, conflict detection, staged deployment, instant rollback, and dry-run decision simulation.
- **Enterprise Multi-Tenancy & Portability**: Dual delivery as a managed multi-tenant SaaS or self-hosted deployment for strictly isolated or air-gapped customer environments.

---

## 2. Component Inventory: Custom Go vs. External Systems

To maintain security integrity and operational reliability without reinventing foundational cryptography or network proxies, SecureMesh deliberately combines vetted industry-standard components with high-value product orchestration:

| Component | Category | Provider / Source | Role & Responsibility in SecureMesh |
|---|---|---|---|
| **SecureMesh Control Plane** | Custom Software | Go (Custom) | REST/Management APIs, RBAC, tenant isolation, policy compilation, configuration distribution, audit logging, licensing. |
| **SecureMesh Connector / Agent** | Custom Software | Go (Custom) | Host/cluster daemon that connects outbound to Control Plane, synchronizes policies, and drives local Envoy sidecars. |
| **Envoy Proxy** | External Standard | Envoy Community | High-performance data-plane proxy handling mTLS termination, L4/L7 traffic routing, rate limiting, and policy enforcement filter. |
| **SPIRE (SPIFFE Runtime Engine)** | External Standard | Cloud Native Computing Foundation (CNCF) | Workload attestation, identity minting, short-lived X.509 SVID rotation via Workload API. |
| **PostgreSQL** | External Standard | PostgreSQL Global Dev Group | Persistent relational storage for organizations, environments, workloads, policies, and audit logs with Row-Level Security (RLS). |
| **OpenTelemetry (OTel)** | External Standard | CNCF | Vendor-agnostic telemetry collection, distributed tracing (W3C trace context), and Prometheus metrics export. |
| **AWS KMS / Vault** | External Standard | AWS / HashiCorp / Local AES-GCM | Master key management for tenant token signing, envelope encryption, and license signature verification. |
| **S3 / Object Storage** | External Standard | AWS S3 / MinIO | Tamper-resistant, immutable cold storage for audit event archives and disaster recovery snapshots. |

---

## 3. Detailed Architecture & Operational Planes

### 3.1 Control Plane Modules (Modular Monolith)
SecureMesh adopts a modular Go application architecture, avoiding premature microservice decomposition while maintaining rigorous internal boundaries:

1. **API & Administration (`internal/api`)**:
   - Versioned REST interface (`/v1`) with OpenAPI 3.1 contract.
   - Enforces TLS, request size boundaries, rate limits, correlation IDs, and input sanitization.
   - Prevents sensitive credential leakage in responses and error messages.

2. **Tenant & Organization Engine (`internal/auth`)**:
   - Multi-tenant data segregation enforcing tenant context on all operations.
   - Granular RBAC supporting roles: Platform Administrator, Support Operator, Organization Owner, Organization Administrator, Security Administrator, Policy Approver, Read-Only Auditor, Billing Administrator, and Automation Client.

3. **Workload Registry (`internal/models`)**:
   - Maintains catalog of services, environments (Dev, Staging, Prod), IP/DNS metadata, and associated SPIFFE trust domains.
   - Does not assume registration is proof of identity; requires verifiable SPIRE attestation.

4. **Policy Management & Compilation (`internal/policy`)**:
   - Declarative policy rules mapping source identities to destination endpoints, protocols, methods, and paths.
   - Rule validation pipeline: detects overlaps, ambiguities, and invalid wildcards.
   - Compiles high-level SecureMesh policies into Envoy filter chains and RBAC network filters.
   - Staged rollout engine supporting canary deployments and zero-downtime rollbacks.

5. **Configuration Distribution (`internal/envoy`)**:
   - Authenticated configuration streaming. Envoy sidecars receive signed, versioned configuration bundles.
   - Acknowledgment (ACK/NACK) tracking to detect configuration drift across fleets.

6. **Audit & Compliance (`internal/audit`)**:
   - Append-only structured audit logs capturing all privileged changes and security policy decisions.
   - Automatic redaction of sensitive tokens and authorization headers.
   - Export adapters for S3, CloudWatch, and enterprise SIEMs.

7. **Licensing & Commercialization (`internal/licensing`)**:
   - Tiered plans (Starter, Business, Enterprise) with quota enforcement (workloads, environments, policies).
   - Offline cryptographic license verification for self-hosted instances.

---

## 4. Data Plane & Traffic Enforcement Flow

```mermaid
sequenceDiagram
    autonumber
    participant AppA as Workload A (Client)
    participant EnvoyA as Envoy Sidecar A
    participant Spire as SPIRE Agent (Workload API)
    participant EnvoyB as Envoy Sidecar B
    participant AppB as Workload B (Server)

    Note over EnvoyA,Spire: Background: Fetch short-lived X.509 SVID (mTLS identity)
    EnvoyA->>Spire: Fetch X.509 SVID & Trust Bundle
    Spire-->>EnvoyA: Return SVID (spiffe://corp.internal/ns/prod/sa/order-service)
    EnvoyB->>Spire: Fetch X.509 SVID & Trust Bundle
    Spire-->>EnvoyB: Return SVID (spiffe://corp.internal/ns/prod/sa/payment-service)

    AppA->>EnvoyA: HTTP POST /v1/payments (plaintext on localhost/UDS)
    Note over EnvoyA: Inject W3C Trace Context & Correlation ID
    EnvoyA->>EnvoyB: TLS 1.3 Handshake (mTLS with Client & Server SVIDs)
    Note over EnvoyB: Validate Certificate Chain against SPIFFE Trust Bundle
    Note over EnvoyB: Evaluate Default-Deny Policy: Is Client Authorized for POST /v1/payments?
    alt Authorized
        EnvoyB->>AppB: Forward request to localhost:8080
        AppB-->>EnvoyB: HTTP 200 OK
        EnvoyB-->>EnvoyA: Encrypted HTTP 200 OK
        EnvoyA-->>AppA: HTTP 200 OK
    else Denied / No Matching Rule
        Note over EnvoyB: Emit Security Audit Event (DENY_UNAUTHORIZED)
        EnvoyB-->>EnvoyA: HTTP 403 Forbidden
        EnvoyA-->>AppA: HTTP 403 Forbidden
    end
```

---

## 5. Fail-Safe & Degraded State Behavior

| Failure Mode | Data-Plane Impact | Recovery / Mitigating Control |
|---|---|---|
| **Control Plane Unreachable** | **Zero Impact to In-Flight Traffic.** Envoy sidecars continue enforcing active policies. | Last-known-good configuration remains active for up to `MaxStalenessDuration` (e.g., 24h). Connectors back off and reconnect. |
| **SPIRE Agent Unreachable** | Existing connections proceed. New connections succeed until existing short-lived SVID expires. | SPIRE agents are deployed locally per node / VM to eliminate network partition risk. Emergency grace periods trigger alerts before certificate expiry. |
| **Invalid Policy Pushed** | **Rejected at compilation or agent verification.** | Connector validates configuration schema and signatures before applying. If invalid, NACK is sent and previous valid configuration is preserved. |
| **PostgreSQL DB Outage** | Control Plane enters read-only emergency state. Management APIs reject mutations; health checks reflect degraded state. | Data planes continue operating independently without synchronous DB calls. |
| **Network Partition (Cloud to Host)** | Local workload communication unaffected within customer cluster. | Customer connector queues security telemetry locally in bounded buffer; flushes on reconnection. |

---

## 6. Commercial Deployment Models

### 6.1 SecureMesh Cloud (Hosted SaaS)
- **Control Plane**: Multi-tenant cluster managed by SecureMesh in AWS (ECS Fargate + RDS Multi-AZ + AWS KMS).
- **Customer Premises**: Lightweight SecureMesh Connector installed in customer Kubernetes/VM clusters. Initiates **outbound HTTPS/TLS connections only** (port 443) to the SaaS control plane.
- **Isolation**: Row-Level Security (RLS) in PostgreSQL, tenant-keyed cryptographic envelopes, strictly scoped JWTs.

### 6.2 SecureMesh Self-Hosted (Air-Gapped / Private Cloud)
- **Full Stack Deployment**: Control plane, database, and agents deployed entirely on customer-owned infrastructure via Docker Compose or Helm.
- **License Enforcement**: Signed offline Ed25519 license keys specifying permitted workload caps and expiration dates.
- **No Phone-Home Requirement**: System operates fully functional without outbound internet connectivity.
