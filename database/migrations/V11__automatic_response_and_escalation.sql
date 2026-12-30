-- Automatic risk- and class-based response policies, repeat-offender escalation,
-- query-level blocking, and client IP / session propagation from connectors.

ALTER TABLE connector_events
    ADD COLUMN IF NOT EXISTS client_addr VARCHAR(64),
    ADD COLUMN IF NOT EXISTS session_id VARCHAR(128);

ALTER TABLE blocked_entities
    DROP CONSTRAINT IF EXISTS blocked_entities_target_type_check;

ALTER TABLE blocked_entities
    ADD CONSTRAINT blocked_entities_target_type_check
    CHECK (target_type IN ('USER', 'IP', 'QUERY'));

ALTER TABLE blocked_entities
    ADD COLUMN IF NOT EXISTS auto_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS trigger_count INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS source_event_id UUID REFERENCES monitored_events(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS organization_response_policies (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    auto_response_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    auto_block_sql_injection BOOLEAN NOT NULL DEFAULT TRUE,
    auto_block_nosql_injection BOOLEAN NOT NULL DEFAULT TRUE,
    auto_rollback_privilege_abuse BOOLEAN NOT NULL DEFAULT TRUE,
    auto_block_abnormal_high BOOLEAN NOT NULL DEFAULT TRUE,
    query_repeat_threshold INTEGER NOT NULL DEFAULT 2 CHECK (query_repeat_threshold >= 1 AND query_repeat_threshold <= 20),
    user_repeat_threshold INTEGER NOT NULL DEFAULT 3 CHECK (user_repeat_threshold >= 1 AND user_repeat_threshold <= 50),
    ip_repeat_threshold INTEGER NOT NULL DEFAULT 3 CHECK (ip_repeat_threshold >= 1 AND ip_repeat_threshold <= 50),
    window_minutes INTEGER NOT NULL DEFAULT 15 CHECK (window_minutes >= 1 AND window_minutes <= 1440),
    updated_by VARCHAR(64),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

INSERT INTO organization_response_policies (organization_id)
SELECT id FROM organizations
ON CONFLICT (organization_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS auto_response_actions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_id UUID NOT NULL REFERENCES monitored_events(id) ON DELETE CASCADE,
    threat_class VARCHAR(32) NOT NULL,
    risk_band VARCHAR(16) NOT NULL,
    risk_score NUMERIC(6,5) NOT NULL,
    action_taken VARCHAR(32) NOT NULL,
    executed BOOLEAN NOT NULL DEFAULT TRUE,
    db_user VARCHAR(128) NOT NULL,
    client_addr VARCHAR(64),
    query_pattern VARCHAR(512),
    auto_blocked_targets VARCHAR(255),
    trigger_reason VARCHAR(500) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auto_response_actions_org_created
    ON auto_response_actions (organization_id, created_at DESC);
