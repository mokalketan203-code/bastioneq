#!/usr/bin/env bash
# ==============================================================================
# SecureMesh Production Deployment & Health Probe Orchestrator
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

echo "=========================================================="
echo "  SecureMesh - Production Readiness & Deployment Pipeline "
echo "=========================================================="

# 1. Environment Verification
if [ ! -f .env ]; then
  if [ -f .env.example ]; then
    echo "[!] .env file not found. Copying from .env.example..."
    cp .env.example .env
    echo "[!] Generated default .env file. Please review your credentials."
  else
    echo "[-] Error: Neither .env nor .env.example found."
    exit 1
  fi
fi

# 2. Check for Docker and Docker Compose
echo "[*] Checking Docker runtime prerequisites..."
if ! command -v docker &> /dev/null; then
  echo "[-] Error: docker is not installed or not in PATH."
  exit 1
fi

COMPOSE_CMD=""
if docker compose version &> /dev/null; then
  COMPOSE_CMD="docker compose"
elif command -v docker-compose &> /dev/null; then
  COMPOSE_CMD="docker-compose"
else
  echo "[-] Error: docker compose or docker-compose is required."
  exit 1
fi
echo "[+] Detected compose tool: ${COMPOSE_CMD}"

# 3. Build & Orchestration
MODE="${1:-dev}"
COMPOSE_FILE="docker-compose.yml"
if [ "${MODE}" = "prod" ]; then
  COMPOSE_FILE="docker-compose.prod.yml"
  echo "[*] Deploying in PRODUCTION mode using ${COMPOSE_FILE}..."
else
  echo "[*] Deploying in STANDARD mode using ${COMPOSE_FILE}..."
fi

echo "[*] Building container images..."
${COMPOSE_CMD} -f "${COMPOSE_FILE}" build

echo "[*] Launching services..."
${COMPOSE_CMD} -f "${COMPOSE_FILE}" up -d

# 4. Probe Orchestration Verification
echo "[*] Waiting for Control Plane and PostgreSQL readiness probes..."
MAX_ATTEMPTS=30
ATTEMPT=0
HEALTH_URL="http://localhost:8080/healthz"
READY_URL="http://localhost:8080/readyz"

while [ ${ATTEMPT} -lt ${MAX_ATTEMPTS} ]; do
  ATTEMPT=$((ATTEMPT + 1))
  sleep 2
  
  if curl -sf "${HEALTH_URL}" > /dev/null 2>&1; then
    echo "[+] Liveness probe passed (${HEALTH_URL})"
    if curl -sf "${READY_URL}" > /dev/null 2>&1; then
      echo "[+] Readiness probe passed (${READY_URL}) - Database connected & migrations verified."
      break
    fi
  fi
  echo "  ...waiting for service readiness (attempt ${ATTEMPT}/${MAX_ATTEMPTS})"
done

if [ ${ATTEMPT} -eq ${MAX_ATTEMPTS} ]; then
  echo "[-] Timed out waiting for SecureMesh services to become ready."
  ${COMPOSE_CMD} -f "${COMPOSE_FILE}" logs --tail 50
  exit 1
fi

echo "=========================================================="
echo "  SecureMesh Deployment Complete and Operational!         "
echo "  Control Plane: http://localhost:8080                     "
echo "  Web Dashboard: http://localhost:3000                     "
echo "  Health Endpoint: http://localhost:8080/healthz           "
echo "  Readiness Endpoint: http://localhost:8080/readyz         "
echo "=========================================================="
