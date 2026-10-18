# SecureMesh Incident Response & Emergency Operations

## 1. Triage & Incident Classification
- **SEV-1 (Critical Security Breach)**: Active compromise of SPIFFE signing keys, cross-tenant data leak, or control plane root access. Response SLA: Immediate page, 15-minute response.
- **SEV-2 (High Security Alert)**: Spike in policy authorization denials indicating network reconnaissance; invalid configuration publication attempt. Response SLA: 30 minutes.
- **SEV-3 (Degraded Operational Health)**: Loss of redundant database replica; connector heartbeat drift. Response SLA: 2 hours.

---

## 2. Emergency Workload Revocation Workflow
If a workload container is compromised (e.g. via Remote Code Execution vulnerability):

1. **Immediate Policy Revocation via SecureMesh API**:
   ```bash
   curl -X POST https://api.securemesh.internal/v1/policies \
     -H "Authorization: Bearer ${SEC_ADMIN_TOKEN}" \
     -d '{
       "environment_id": "env-prod-1",
       "name": "emergency-isolate-compromised-service",
       "rules": [
         {
           "source_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/compromised-app",
           "destination_spiffe_id": "*",
           "action": "DENY"
         }
       ]
     }'
   ```
2. **Deploy Policy to Fleets**:
   Triggers instant dynamic xDS push to all Envoy sidecars. In-flight and new connections from the compromised SPIFFE ID are terminated with HTTP 403 Forbidden in $< 500$ milliseconds.
3. **SPIRE SVID Revocation**:
   Revoke entry in SPIRE Server, preventing the compromised container from renewing its X.509 SVID upon expiry (maximum lifetime: 1 hour).

---

## 3. Cryptographic Key Rotation Runbook
- **Master JWT Secret**: Update secret in AWS Secrets Manager; restart control plane instances in rolling fashion. Old tokens expire within their 24-hour TTL.
- **SPIFFE Trust Bundle Rotation**: Follow standard dual-bundle overlap protocol. Publish new root CA certificate in trust bundle alongside existing root; issue SVIDs signed by new CA; once all workloads rotate ($> 1$ hour), retire the old root CA.
