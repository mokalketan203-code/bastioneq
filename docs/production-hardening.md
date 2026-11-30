# SecureMesh Production Hardening & Compliance Checklist

This document details the security hardening specifications required before promoting SecureMesh into commercial, air-gapped, or regulated (SOC2, PCI-DSS, ISO 27001, HIPAA) production environments.

---

## 1. Container & Kubernetes Workload Hardening

### 1.1 Pod Security Standards (Restricted Profile)
All SecureMesh pods comply with the Kubernetes **Restricted** Pod Security Standard:

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: controlplane
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
          - ALL
```

- **Non-Root Execution**: Runs strictly as UID `10001`. Never execute containers as root (`UID 0`).
- **Read-Only Root Filesystem**: Prevents attackers or compromised dependencies from writing binaries, modifying libraries, or installing rootkits.
- **Dropped Linux Capabilities**: Strips all elevated capabilities (`NET_ADMIN`, `SYS_ADMIN`, `DAC_OVERRIDE`).

---

## 2. Network Security & Perimeter Defense

### 2.1 Egress & Ingress Network Policies
Strict Kubernetes `NetworkPolicy` resources isolate the control plane:

- **Ingress**: Only accept incoming HTTP traffic on port `8080` from verified ingress controllers (e.g. `ingress-nginx`) or envoy agents within the cluster.
- **Egress**: Restrict outbound traffic strictly to:
  - Port `5432` (PostgreSQL database server)
  - Port `443` (Cloud KMS, AWS S3, or external SIEM webhooks)
  - Disallow all arbitrary egress to untrusted internet CIDR ranges.

---

## 3. Database & Multi-Tenant Isolation

### 3.1 PostgreSQL Row-Level Security (RLS)
Every table containing customer data has RLS enabled:

```sql
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE workloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_policy ON policies
  FOR ALL
  USING (organization_id = CURRENT_SETTING('app.current_org_id', true));
```

- **Non-Superuser App User**: The application connects using `securemesh_admin` which does **not** possess `BYPASSRLS` privileges.
- **Connection Isolation**: The tenant context `app.current_org_id` is set per-transaction and cleared before returning connections to the pool.

---

## 4. Cryptographic Keys & Secrets Management

| Asset | Hardening Standard | Rotation Frequency |
|---|---|---|
| **JWT Signing Secret** | HMAC-SHA256, minimum 256 bits (32 random bytes, high entropy). | 90 days or on personnel offboarding. |
| **PostgreSQL Password** | Alphanumeric + symbols, minimum 32 characters, injected via Kubernetes Secret. | 90 days. |
| **SPIFFE X.509 SVIDs** | Short-lived certificates (maximum 24-hour TTL) rotated automatically by SPIRE. | Every 12-24 hours. |
| **TLS Ciphers** | Strict TLS 1.3 only: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`. | Continuously enforced. |

---

## 5. Web Dashboard Security & Browser Defense

The Nginx dashboard reverse proxy delivers defense-in-depth HTTP security headers on all responses:

- **`X-Frame-Options: DENY`**: Eliminates Clickjacking attacks.
- **`X-Content-Type-Options: nosniff`**: Prevents MIME-type sniffing vulnerabilities.
- **`X-XSS-Protection: 1; mode=block`**: Prevents reflective cross-site scripting in legacy browsers.
- **`Referrer-Policy: strict-origin-when-cross-origin`**: Prevents internal route leaking in HTTP Referer headers.
- **Session Tokens**: Stored exclusively in browser memory with sessionStorage fallback; zero exposure in persistent localStorage or URL parameters.

---

## 6. Audit Trail & Tamper Resistance

- **Cryptographic Chaining**: Every audit entry computes:
  $$\text{hash}_n = \text{SHA-256}(\text{hash}_{n-1} \,\|\, \text{payload}_n)$$
- **Automated Verification**: Regular verification runs against `/v1/audit-events/verify` to assert that zero rows have been modified, deleted, or backdated.
- **SIEM Export**: Real-time webhook streaming sends audit events directly to external append-only SIEM systems (Splunk, Datadog, AWS CloudWatch).
