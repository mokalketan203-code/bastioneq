# SecureMesh Bare-Metal & Virtual Machine (VM) Deployment Guide

## 1. Overview
SecureMesh natively supports bare-metal servers, AWS EC2 instances, GCP Compute Engine, and on-premises VMware/KVM virtual machines. 

In VM environments, each node runs:
1. **SecureMesh Connector Agent** (manages local policy synchronization).
2. **Envoy Proxy** (local systemd service or Docker container).
3. **SPIRE Agent** (attests the host process via Unix domain sockets).

---

## 2. System Prerequisites
- Linux OS: Ubuntu 22.04 LTS, RHEL 9+, Debian 12+, or Amazon Linux 2023.
- System Architecture: `x86_64` or `arm64`.
- Network: Outbound HTTPS (TCP port 443) access to the SecureMesh Control Plane. No inbound public ports required.

---

## 3. Host Systemd Service Unit: SecureMesh Control Plane

For self-hosted control plane installations on a dedicated VM:

Create `/etc/systemd/system/securemesh-controlplane.service`:
```ini
[Unit]
Description=SecureMesh Unified Control Plane Service
Documentation=https://github.com/securemesh/securemesh
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=securemesh
Group=securemesh
WorkingDirectory=/opt/securemesh
ExecStart=/usr/local/bin/securemesh-controlplane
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
EnvironmentFile=/etc/securemesh/controlplane.env

[Install]
WantedBy=multi-user.target
```

Create `/etc/securemesh/controlplane.env` with restricted permissions (`chmod 600`):
```ini
SECUREMESH_ENV=production
SECUREMESH_SERVER_HOST=127.0.0.1
SECUREMESH_SERVER_PORT=8080
SECUREMESH_DB_HOST=10.0.1.25
SECUREMESH_DB_PORT=5432
SECUREMESH_DB_USER=securemesh_app
SECUREMESH_DB_PASSWORD=<STRONG_ROTATED_DB_PASSWORD>
SECUREMESH_DB_NAME=securemesh
SECUREMESH_DB_SSLMODE=require
SECUREMESH_JWT_SECRET=<STRONG_32_CHAR_JWT_SECRET>
SECUREMESH_LOG_LEVEL=info
```

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now securemesh-controlplane
sudo systemctl status securemesh-controlplane
```
