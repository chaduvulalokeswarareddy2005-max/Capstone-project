-- V12: Temporary login IP block expiry, alert notification cooldown/SUPPRESSED status,
-- generalized DELAYED dispatch mode, and DB enforcement of disabled raw query collection.

ALTER TABLE blocked_entities
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP WITH TIME ZONE;

CREATE INDEX IF NOT EXISTS idx_blocked_entities_expires
    ON blocked_entities (active, expires_at);

ALTER TABLE alert_notifications
    DROP CONSTRAINT IF EXISTS alert_notifications_dispatch_mode_check;

UPDATE alert_notifications
SET dispatch_mode = 'DELAYED'
WHERE dispatch_mode = 'DELAYED_5M';

ALTER TABLE alert_notifications
    ADD CONSTRAINT alert_notifications_dispatch_mode_check
    CHECK (dispatch_mode IN ('IMMEDIATE', 'DELAYED'));

ALTER TABLE alert_notifications
    DROP CONSTRAINT IF EXISTS alert_notifications_status_check;

ALTER TABLE alert_notifications
    ADD CONSTRAINT alert_notifications_status_check
    CHECK (status IN ('PENDING', 'SENT', 'SIMULATED', 'FAILED', 'SUPPRESSED'));

ALTER TABLE alert_notifications
    ADD COLUMN IF NOT EXISTS cooldown_key VARCHAR(255),
    ADD COLUMN IF NOT EXISTS suppressed_count INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_alert_notifications_cooldown
    ON alert_notifications (organization_id, cooldown_key, channel, status, created_at DESC);

UPDATE monitored_databases
SET raw_query_collection_enabled = FALSE
WHERE raw_query_collection_enabled <> FALSE;

ALTER TABLE monitored_databases
    DROP CONSTRAINT IF EXISTS monitored_databases_raw_query_disabled_check;

ALTER TABLE monitored_databases
    ADD CONSTRAINT monitored_databases_raw_query_disabled_check
    CHECK (raw_query_collection_enabled = FALSE);
