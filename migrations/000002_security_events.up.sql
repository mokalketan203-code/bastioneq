-- SecureMesh Migration 000002: Security Events Telemetry Table
-- Records data-plane authorization decisions, mTLS attestation results, and security alerts.

CREATE TABLE IF NOT EXISTS security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    environment_id UUID REFERENCES environments(id) ON DELETE CASCADE,
    source_identity VARCHAR(255) NOT NULL,
    destination_identity VARCHAR(255) NOT NULL,
    protocol VARCHAR(50) NOT NULL,
    method VARCHAR(20),
    path TEXT,
    decision VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'INFO',
    policy_id UUID REFERENCES policies(id) ON DELETE SET NULL,
    policy_version INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_org_env_time ON security_events(organization_id, environment_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_decision ON security_events(decision);
