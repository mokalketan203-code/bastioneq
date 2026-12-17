# Contributing to BastionEQ

Thank you for contributing to **BastionEQ**! Whether you are fixing a bug, hardening security, or adding new policy capabilities, please follow these guidelines.

## Prerequisites
- **Go**: 1.27+
- **Node.js**: 20+ & npm
- **Docker** / **Helm 3** (optional, for container & Kubernetes testing)

## Local Development Setup

```bash
git clone https://github.com/mokalketan203-code/bastioneq.git
cd bastioneq
```

### 1. Run the Backend Control Plane
```bash
export BASTIONEQ_ENV=development
export BASTIONEQ_DB_BACKEND=memory
go run ./cmd/bastioneq-controlplane
```

### 2. Run the Web Dashboard
```bash
cd web
npm install
npm run dev
```

## Verification Checklist Before Submitting a PR

Every pull request must pass all automated checks:

```bash
# 1. Go static analysis & tests
go vet ./...
go test ./...

# 2. Frontend type-check, build, and dependency audit
cd web
npm run build
npm audit --audit-level=moderate

# 3. Helm chart lint (if modifying deployments/helm/bastioneq)
helm lint deployments/helm/bastioneq
```

## Coding & Security Standards
- Never commit `.env` files, real API keys, private keys, or production credentials.
- Every new API endpoint must enforce authentication, RBAC permissions, and `organization_id` tenant isolation.
- Include unit or negative security tests for new authorization, validation, or policy rules.
- Use clear, imperative commit messages (e.g., `feat(policy): ...`, `fix(ui): ...`, `security: ...`).
