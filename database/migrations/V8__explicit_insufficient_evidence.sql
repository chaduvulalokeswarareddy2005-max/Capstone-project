ALTER TABLE detection_results
    DROP CONSTRAINT detection_results_threat_class_check,
    ADD CONSTRAINT detection_results_threat_class_check
        CHECK (threat_class IN (
            'UNKNOWN', 'BENIGN', 'SQL_INJECTION', 'NOSQL_INJECTION', 'ABNORMAL_QUERY', 'PRIVILEGE_ABUSE'
        )),
        ADD COLUMN evidence_sufficiency VARCHAR(32) NOT NULL DEFAULT 'INSUFFICIENT',
    ADD CONSTRAINT detection_results_evidence_sufficiency_check
        CHECK (evidence_sufficiency IN ('INSUFFICIENT', 'SUPPORTED_RULE_MATCH'));

UPDATE detection_results
SET threat_class = 'UNKNOWN',
    explanation = 'No supported high-confidence deterministic threat rule matched; threat classification is unknown.'
WHERE model_version = 'rules-v1'
  AND threat_class = 'BENIGN';

UPDATE detection_results
SET evidence_sufficiency = 'SUPPORTED_RULE_MATCH'
WHERE model_version = 'rules-v1'
  AND rule_id = 'PRIVILEGE_ROLE_CHANGE';
