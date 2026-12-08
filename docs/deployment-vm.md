# BastionEQ Bare-Metal & Virtual Machine (VM) Deployment Guide

## 1. Overview
BastionEQ natively supports bare-metal servers, AWS EC2 instances, GCP Compute Engine, and on-premises VMware/KVM virtual machines. 

In VM environments, each node runs:
1. **BastionEQ Connector Agent** (manages local policy synchronization).
2. **Envoy Proxy** (local systemd service or Docker container).
3. **SPIRE Agent** (attests the host process via Unix domain sockets).

---

## 2. System Prerequisites
- Linux OS: Ubuntu 22.04 LTS, RHEL 9+, Debian 12+, or Amazon Linux 2023.
- System Architecture: `x86_64` or `arm64`.
- Network: Outbound HTTPS (TCP port 443) access to the BastionEQ Control Plane. No inbound public ports required.

---

## 3. Host Systemd Service Unit: BastionEQ Control Plane

For self-hosted control plane installations on a dedicated VM:

Create `/etc/systemd/system/bastioneq-controlplane.service`:
```ini
[Unit]
Description=BastionEQ Unified Control Plane Service
Documentation=https://github.com/bastioneq/bastioneq
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=bastioneq
Group=bastioneq
WorkingDirectory=/opt/bastioneq
ExecStart=/usr/local/bin/bastioneq-controlplane
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536

# Security Hardening
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictRealtime=true

# Environment Variables
EnvironmentFile=/etc/bastioneq/controlplane.env

[Install]
WantedBy=multi-user.target
```

Create `/etc/bastioneq/controlplane.env` with restricted permissions (`chmod 600`):
```ini
BASTIONEQ_ENV=production
BASTIONEQ_SERVER_HOST=127.0.0.1
BASTIONEQ_SERVER_PORT=8080
BASTIONEQ_DB_HOST=10.0.1.25
BASTIONEQ_DB_PORT=5432
BASTIONEQ_DB_USER=bastioneq_app
BASTIONEQ_DB_PASSWORD=<STRONG_ROTATED_DB_PASSWORD>
BASTIONEQ_DB_NAME=bastioneq
BASTIONEQ_DB_SSLMODE=require
BASTIONEQ_JWT_SECRET=<STRONG_32_CHAR_JWT_SECRET>
BASTIONEQ_LOG_LEVEL=info
```

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bastioneq-controlplane
sudo systemctl status bastioneq-controlplane
```
