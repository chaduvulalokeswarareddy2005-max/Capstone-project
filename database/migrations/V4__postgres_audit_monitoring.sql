ALTER TABLE monitored_databases
    ADD COLUMN retention_enforced_after TIMESTAMPTZ NOT NULL DEFAULT now();

ALTER TABLE connector_registrations
    ADD COLUMN monitoring_status VARCHAR(24) NOT NULL DEFAULT 'CONNECTED'
        CHECK (monitoring_status IN ('CONNECTED', 'MONITORING', 'DEGRADED', 'ERROR')),
    ADD COLUMN last_log_file VARCHAR(255),
    ADD COLUMN last_log_offset BIGINT NOT NULL DEFAULT 0 CHECK (last_log_offset >= 0),
    ADD COLUMN last_event_at TIMESTAMPTZ,
    ADD COLUMN parsing_error_count BIGINT NOT NULL DEFAULT 0 CHECK (parsing_error_count >= 0),
    ADD COLUMN log_gap_count BIGINT NOT NULL DEFAULT 0 CHECK (log_gap_count >= 0),
    ADD COLUMN duplicate_event_count BIGINT NOT NULL DEFAULT 0 CHECK (duplicate_event_count >= 0);
ALTER TABLE connector_registrations
    ADD COLUMN configuration_change_count BIGINT NOT NULL DEFAULT 0 CHECK (configuration_change_count >= 0);

ALTER TABLE connector_events
    ADD COLUMN actor VARCHAR(128) NOT NULL DEFAULT '[LEGACY]',
    ADD COLUMN database_name VARCHAR(128) NOT NULL DEFAULT '[LEGACY]',
    ADD COLUMN object_type VARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN object_name VARCHAR(256) NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN operation_type VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN';

CREATE INDEX idx_connector_events_retention
    ON connector_events(database_id, received_at);
