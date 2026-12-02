ALTER TABLE detection_results
    ADD COLUMN rule_id VARCHAR(64),
    ADD COLUMN explanation VARCHAR(512);

ALTER TABLE risk_assessments
    ADD COLUMN risk_band VARCHAR(16)
        CHECK (risk_band IS NULL OR risk_band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    ADD COLUMN evaluation_version VARCHAR(32);

ALTER TABLE response_decisions
    ADD COLUMN evaluation_version VARCHAR(32);

CREATE UNIQUE INDEX uq_detection_rules_v1_event
    ON detection_results(event_id)
    WHERE model_version = 'rules-v1';

CREATE UNIQUE INDEX uq_risk_rules_v1_event
    ON risk_assessments(event_id)
    WHERE evaluation_version = 'rules-v1';

CREATE UNIQUE INDEX uq_response_rules_v1_event
    ON response_decisions(event_id)
    WHERE evaluation_version = 'rules-v1';
