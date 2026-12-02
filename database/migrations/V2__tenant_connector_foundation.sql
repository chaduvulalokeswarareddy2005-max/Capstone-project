-- Multi-tenant control plane and outbound connector foundation.
-- Customer database credentials and raw query text are not stored here.

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(160) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE organization_memberships (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(16) NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'ANALYST', 'AUDITOR')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE organization_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    invited_username VARCHAR(64) NOT NULL,
    role VARCHAR(16) NOT NULL CHECK (role IN ('ADMIN', 'ANALYST', 'AUDITOR')),
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE monitored_databases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(160) NOT NULL,
    database_type VARCHAR(24) NOT NULL DEFAULT 'POSTGRESQL' CHECK (database_type = 'POSTGRESQL'),
    state VARCHAR(24) NOT NULL DEFAULT 'PENDING_SETUP'
        CHECK (state IN ('PENDING_SETUP', 'CONNECTED', 'MONITORING', 'DEGRADED', 'DISABLED', 'ERROR')),
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_reference VARCHAR(500) NOT NULL,
    raw_query_collection_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    retention_days INTEGER NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);

CREATE TABLE connector_enrollment_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    database_id UUID NOT NULL REFERENCES monitored_databases(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE connector_registrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    database_id UUID NOT NULL REFERENCES monitored_databases(id) ON DELETE CASCADE,
    credential_hash CHAR(64) NOT NULL,
    previous_credential_hash CHAR(64),
    previous_credential_expires_at TIMESTAMPTZ,
    version VARCHAR(64) NOT NULL DEFAULT 'unknown',
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    UNIQUE (organization_id, id)
);

CREATE TABLE connector_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    database_id UUID NOT NULL REFERENCES monitored_databases(id) ON DELETE CASCADE,
    connector_id UUID NOT NULL REFERENCES connector_registrations(id) ON DELETE CASCADE,
    event_time TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    normalized_query_metadata VARCHAR(2000) NOT NULL,
    db_role VARCHAR(128) NOT NULL,
    masked_values JSONB NOT NULL DEFAULT '[]'::jsonb,
    CONSTRAINT connector_event_metadata_only CHECK (
        normalized_query_metadata NOT ILIKE '%raw_query%'
    )
);

CREATE TABLE tenant_audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES users(id),
    actor_username VARCHAR(64),
    action VARCHAR(128) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE monitored_events
    ADD COLUMN organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE audit_logs
    ADD COLUMN organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE;

-- Remove legacy fixture query strings rather than expose them after tenant rollout.
UPDATE monitored_events SET query_text = '[legacy query text removed]';
ALTER TABLE monitored_events DROP COLUMN query_text;

CREATE INDEX idx_memberships_user ON organization_memberships(user_id, organization_id);
CREATE INDEX idx_invitations_expiry ON organization_invitations(expires_at);
CREATE INDEX idx_databases_org_state ON monitored_databases(organization_id, state);
CREATE INDEX idx_connectors_org_database ON connector_registrations(organization_id, database_id);
CREATE INDEX idx_connector_events_org_time ON connector_events(organization_id, event_time DESC);
CREATE INDEX idx_tenant_audit_org_created ON tenant_audit_logs(organization_id, created_at DESC);
CREATE INDEX idx_events_org_time ON monitored_events(organization_id, event_time DESC);
CREATE INDEX idx_audit_org_created ON audit_logs(organization_id, created_at DESC);

ALTER TABLE system_settings
    ALTER COLUMN enforcement_enabled SET DEFAULT FALSE,
    ALTER COLUMN response_mode SET DEFAULT 'RECOMMENDATION_ONLY';

UPDATE system_settings
SET enforcement_enabled = FALSE,
    response_mode = 'RECOMMENDATION_ONLY',
    updated_at = now(),
    updated_by = NULL;
