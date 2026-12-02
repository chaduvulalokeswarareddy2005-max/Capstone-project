-- Query-level threat indicators for five-class detection.
ALTER TABLE connector_events ADD COLUMN IF NOT EXISTS query_evidence VARCHAR(512) NOT NULL DEFAULT '';
ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS query_evidence VARCHAR(512) NOT NULL DEFAULT '';

ALTER TABLE detection_results
    DROP CONSTRAINT IF EXISTS detection_results_evidence_sufficiency_check,
    ADD CONSTRAINT detection_results_evidence_sufficiency_check
        CHECK (evidence_sufficiency IN ('INSUFFICIENT', 'SUPPORTED_RULE_MATCH', 'NO_INDICATORS_MATCHED'));
