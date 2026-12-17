# Security Policy

## Reporting a Vulnerability

BastionEQ is a security-critical zero-trust workload protection platform. We take every vulnerability report seriously and appreciate responsible disclosure.

**Please DO NOT open public GitHub issues for suspected security vulnerabilities.**

Instead, please report security issues privately using one of the following channels:
1. **GitHub Private Vulnerability Reporting** (Security tab &rarr; *Report a vulnerability*)
2. **Email**: `security@bastioneq.com`

### What to Include
- Description of the vulnerability and affected component (Control Plane API, Auth/RBAC, Agent, Helm chart, or Web UI).
- Clear steps to reproduce or a minimal proof-of-concept.
- Potential impact (e.g., cross-tenant access, privilege escalation, SSRF, XSS, token bypass).

### Response Timeline
- **Acknowledgment**: Within **48 hours**
- **Triage & Assessment**: Within **5 business days**
- **Patch & Coordinated Disclosure**: As soon as a fix is verified and released

## Supported Versions

| Version | Supported |
|---|---|
| `master` / `1.x` | Yes |

## Built-In Security Architecture
- **Password Hashing**: OWASP Argon2id (`m=65536, t=3, p=2`) with 16-byte CSPRNG salts.
- **Session Security**: HMAC-SHA256 JWTs with strict header/issuer checks, unique `jti`, and server-side `/v1/auth/logout` revocation.
- **SSRF Defense**: Webhook targets require `https://` and block loopback, RFC1918 private networks, cloud metadata endpoints (`169.254.169.254`), DNS rebinding at socket dial time, and HTTP redirects.
- **Multi-Tenant Isolation**: Organization-scoped database queries, RBAC permissions, and tamper-evident SHA-256 audit logs.
