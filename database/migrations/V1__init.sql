-- IDSF control-plane schema (Phase 1)
-- Queries stored here are treated as opaque text and are never executed.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    role            VARCHAR(32) NOT NULL CHECK (role IN ('ADMIN', 'ANALYST', 'AUDITOR')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE system_settings (
    id                      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enforcement_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    response_mode           VARCHAR(32) NOT NULL DEFAULT 'RECOMMENDATION_ONLY'
                            CHECK (response_mode IN ('RECOMMENDATION_ONLY', 'ENFORCEMENT')),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by              UUID REFERENCES users (id)
);

CREATE TABLE monitored_events (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_database     VARCHAR(128) NOT NULL,
    db_user             VARCHAR(128) NOT NULL,
    db_role             VARCHAR(128) NOT NULL,
    session_id          VARCHAR(128),
    client_addr         VARCHAR(64),
    asset_name          VARCHAR(128) NOT NULL,
    asset_sensitivity   NUMERIC(4, 3) NOT NULL CHECK (asset_sensitivity BETWEEN 0 AND 1),
    query_text          TEXT NOT NULL,
    event_time          TIMESTAMPTZ NOT NULL,
    ingested_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    fixture_label       VARCHAR(64)
);

CREATE TABLE detection_results (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id            UUID NOT NULL REFERENCES monitored_events (id) ON DELETE CASCADE,
    threat_class        VARCHAR(32) NOT NULL CHECK (threat_class IN (
                            'BENIGN', 'SQL_INJECTION', 'NOSQL_INJECTION', 'ABNORMAL_QUERY', 'PRIVILEGE_ABUSE'
                        )),
    rule_score          NUMERIC(6, 5) NOT NULL CHECK (rule_score BETWEEN 0 AND 1),
    anomaly_score       NUMERIC(6, 5) NOT NULL CHECK (anomaly_score BETWEEN 0 AND 1),
    combined_score      NUMERIC(6, 5) NOT NULL CHECK (combined_score BETWEEN 0 AND 1),
    model_version       VARCHAR(32) NOT NULL DEFAULT 'phase1-stub',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE risk_assessments (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id            UUID NOT NULL REFERENCES monitored_events (id) ON DELETE CASCADE,
    detection_id        UUID NOT NULL REFERENCES detection_results (id) ON DELETE CASCADE,
    role_factor         NUMERIC(6, 5) NOT NULL CHECK (role_factor BETWEEN 0 AND 1),
    anomaly_factor      NUMERIC(6, 5) NOT NULL CHECK (anomaly_factor BETWEEN 0 AND 1),
    asset_sensitivity   NUMERIC(6, 5) NOT NULL CHECK (asset_sensitivity BETWEEN 0 AND 1),
    impact_factor       NUMERIC(6, 5) NOT NULL CHECK (impact_factor BETWEEN 0 AND 1),
    risk_score          NUMERIC(6, 5) NOT NULL CHECK (risk_score BETWEEN 0 AND 1),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE response_decisions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id                UUID NOT NULL REFERENCES monitored_events (id) ON DELETE CASCADE,
    risk_id                 UUID NOT NULL REFERENCES risk_assessments (id) ON DELETE CASCADE,
    recommended_action      VARCHAR(32) NOT NULL CHECK (recommended_action IN (
                                'MONITOR', 'ALERT_ADMINISTRATOR', 'RESTRICT_SESSION',
                                'BLOCK_QUERY', 'ROLL_BACK_TRANSACTION'
                            )),
    enforcement_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    executed                BOOLEAN NOT NULL DEFAULT FALSE,
    rationale               TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT response_no_execute_without_enforcement
        CHECK (executed = FALSE OR enforcement_enabled = TRUE)
);

CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id        UUID REFERENCES users (id),
    actor_username  VARCHAR(64),
    action          VARCHAR(128) NOT NULL,
    resource_type   VARCHAR(64) NOT NULL,
    resource_id     VARCHAR(64),
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE concurrent_threat_jobs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    status              VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    optimizer           VARCHAR(32) NOT NULL DEFAULT 'CLASSICAL_FALLBACK',
    qubo_payload        JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_payload      JSONB,
    quantum_claimed     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_time ON monitored_events (event_time DESC);
CREATE INDEX idx_events_asset ON monitored_events (asset_name);
CREATE INDEX idx_detection_event ON detection_results (event_id);
CREATE INDEX idx_risk_event ON risk_assessments (event_id);
CREATE INDEX idx_response_event ON response_decisions (event_id);
CREATE INDEX idx_audit_created ON audit_logs (created_at DESC);

INSERT INTO system_settings (id, enforcement_enabled, response_mode)
VALUES (1, FALSE, 'RECOMMENDATION_ONLY')
ON CONFLICT (id) DO NOTHING;
