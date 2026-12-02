ALTER TABLE organizations
    ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 365
        CHECK (retention_days BETWEEN 30 AND 365),
    ADD COLUMN legal_hold BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN monitored_databases.retention_days IS
    'Deprecated by V5: organizations.retention_days is authoritative; retained for compatibility.';
COMMENT ON COLUMN monitored_databases.retention_enforced_after IS
    'Deprecated by V5: retention enforcement is organization-scoped.';

CREATE INDEX idx_monitored_events_org_retention
    ON monitored_events(organization_id, event_time);
CREATE INDEX idx_detection_results_retention
    ON detection_results(event_id, created_at);
CREATE INDEX idx_risk_assessments_retention
    ON risk_assessments(event_id, created_at);
CREATE INDEX idx_response_decisions_retention
    ON response_decisions(event_id, created_at);
CREATE INDEX idx_tenant_audit_retention
    ON tenant_audit_logs(organization_id, created_at);
CREATE INDEX idx_audit_logs_org_retention
    ON audit_logs(organization_id, created_at);
