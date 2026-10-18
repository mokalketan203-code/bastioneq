# SecureMesh Trust Boundaries & Security Architecture

## 1. Overview
SecureMesh establishes well-defined trust boundaries across the control plane, customer connectors, data-plane proxies, and application workloads. No component inside a private network or container namespace is inherently trusted.

```mermaid
flowchart TD
    subgraph TB0["Boundary 0: Public Ingress"]
        Client["Browser / DevOps CLI / API Client"]
        WAF["AWS WAF / HTTPS Ingress"]
    end

    subgraph TB1["Boundary 1: Control Plane Host & Orchestration"]
        API["SecureMesh API Server"]
        AuthZ["RBAC & Tenant Policy Enforcer"]
        PolicyCompiler["Policy Engine"]
        AuditWorker["Audit Logger"]
    end

    subgraph TB2["Boundary 2: Control Plane Persistence"]
        DB[(PostgreSQL Database\nRow-Level Security)]
        KMS["KMS (Envelope Encryption)"]
    end

    subgraph TB3["Boundary 3: Control-to-Connector Outbound Edge"]
        Connector["SecureMesh Connector\n(Customer Infrastructure)"]
    end

    subgraph TB4["Boundary 4: Workload Data Plane (Pod / VM)"]
        subgraph NodeBoundary["Node / Pod Isolation"]
            Sidecar["Envoy Proxy Sidecar"]
            SPIRE["SPIRE Agent (Workload API)"]
            App["Microservice Application"]
        end
    end

    Client -->|HTTPS TLS 1.3 / API Token| WAF
    WAF --> API
    API --> AuthZ
    AuthZ --> PolicyCompiler
    API --> DB
    AuthZ --> KMS
    API --> AuditWorker
    
    Connector -->|mTLS Outbound Long-Poll / gRPC| API
    Connector -->|Signed Dynamic xDS Stream| Sidecar
    Sidecar <-->|Localhost / UDS| App
    Sidecar <-->|Workload API (UDS)| SPIRE
```

---

## 2. Granular Trust Boundary Specifications

### Trust Boundary 0: External Clients $\rightarrow$ Public Management API
- **Untrusted Side**: Web browsers, third-party CI/CD systems, user workstations, open Internet.
- **Trusted Side**: SecureMesh Ingress, WAF, and API Gateway.
- **Enforcement Mechanisms**:
  - TLS 1.3 encryption with strict cipher suites.
  - AWS WAF rate-limiting, geo-blocking, and OWASP Top 10 rule group inspection.
  - HTTP header size caps (16KB) and request body size caps (10MB).
  - Cross-Origin Resource Sharing (CORS) restricted to verified dashboard domains.

### Trust Boundary 1: Authentication & Tenant Boundaries (Tenant A vs Tenant B)
- **Untrusted Side**: Any authenticated user or API token belonging to an organization.
- **Trusted Side**: Other tenant records, platform administration endpoints.
- **Enforcement Mechanisms**:
  - Claims-based cryptographically verified session context (`TenantID`, `UserID`, `Role`).
  - Zero cross-tenant references allowed in path parameters or query bodies.
  - Organization membership validation on every sensitive API invocation.
  - Platform-level endpoints (`/v1/platform/*`) accessible strictly to users holding the `Platform Administrator` role.

### Trust Boundary 2: Control Plane $\rightarrow$ Database Persistence
- **Untrusted Side**: Application logic potentially subjected to SQL injection or parameter pollution.
- **Trusted Side**: PostgreSQL relational store.
- **Enforcement Mechanisms**:
  - Parameterized queries exclusively (`sqlx` or database/sql prepared statements). Zero dynamic string concatenation for SQL queries.
  - Database-level Row-Level Security (RLS) enforcing tenant filtering even if application-level code contains an omission.
  - Least-privilege database user permissions (revoked `DROP`, `TRUNCATE`, and schema alter rights in runtime pool).

### Trust Boundary 3: Control Plane $\rightarrow$ Customer Connector (Hybrid Edge)
- **Untrusted Side**: Customer on-premises or public cloud cluster network.
- **Trusted Side**: Central SecureMesh Control Plane.
- **Enforcement Mechanisms**:
  - **Outbound-only connection**: Connectors initiate long-lived TLS connections out to the control plane; the control plane never requires inbound ports into customer VPCs.
  - Connector registration via cryptographically signed single-use bootstrap tokens.
  - Control plane verifies connector identity via client certificates issued during bootstrap.
  - Connectors cannot request or receive configuration for any tenant other than their bound organization.

### Trust Boundary 4: Data Plane Proxy $\rightarrow$ Workload Application
- **Untrusted Side**: Microservice application code (potentially vulnerable to RCE, SSRF, or dependency flaws).
- **Trusted Side**: Envoy proxy sidecar and SPIRE agent.
- **Enforcement Mechanisms**:
  - Envoy communicates with the local application via `127.0.0.1` or a private UNIX Domain Socket (UDS) inside the same container network namespace.
  - Host firewall / Kubernetes NetworkPolicies prohibit direct external ingress to application ports, requiring all incoming traffic to route through Envoy.
  - SPIRE agent Workload API listens strictly on a protected local UDS (`/run/spire/sockets/agent.sock`) with file ownership restricted to the sidecar user/group.

### Trust Boundary 5: Workload $\leftrightarrow$ Peer Workload (Inter-Service Network)
- **Untrusted Side**: Host network, Kubernetes pod overlay network, cloud VPC.
- **Trusted Side**: Decrypted application payload inside the receiving Envoy sidecar.
- **Enforcement Mechanisms**:
  - Mutual TLS 1.3 with peer certificate validation against the organization's SPIFFE trust bundle.
  - Default-Deny RBAC policy evaluation: Even with a valid cryptographic certificate, traffic is dropped unless an explicit allow rule permits the specific `(source_spiffe_id, dest_spiffe_id, method, path)` combination.
