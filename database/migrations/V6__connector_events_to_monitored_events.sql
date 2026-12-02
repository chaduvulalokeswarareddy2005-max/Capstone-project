ALTER TABLE monitored_events
    ALTER COLUMN asset_sensitivity DROP NOT NULL,
    ALTER COLUMN asset_name TYPE VARCHAR(256),
    ADD COLUMN database_id UUID REFERENCES monitored_databases(id) ON DELETE CASCADE,
    ADD COLUMN connector_id UUID REFERENCES connector_registrations(id) ON DELETE CASCADE,
    ADD COLUMN connector_event_id UUID UNIQUE REFERENCES connector_events(id) ON DELETE CASCADE,
    ADD COLUMN object_type VARCHAR(64),
    ADD COLUMN operation_type VARCHAR(32),
    ADD COLUMN normalized_query_metadata VARCHAR(2000);

CREATE INDEX idx_monitored_events_database_time
    ON monitored_events(database_id, event_time DESC);
