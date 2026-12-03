-- Alert notification settings, automatic risk-based alert dispatch log, and optional user/IP blocklist.

CREATE TABLE IF NOT EXISTS organization_alert_settings (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    alert_email VARCHAR(255) NOT NULL,
    mobile_number VARCHAR(32),
    email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    sms_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    whatsapp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    medium_delay_minutes INTEGER NOT NULL DEFAULT 5 CHECK (medium_delay_minutes >= 1 AND medium_delay_minutes <= 60),
    updated_by VARCHAR(64),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS alert_notifications (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_id UUID REFERENCES monitored_events(id) ON DELETE CASCADE,
    threat_class VARCHAR(32) NOT NULL,
    risk_band VARCHAR(16) NOT NULL,
    risk_score NUMERIC(6,5) NOT NULL,
    channel VARCHAR(16) NOT NULL CHECK (channel IN ('EMAIL', 'SMS', 'WHATSAPP')),
    recipient VARCHAR(255) NOT NULL,
    dispatch_mode VARCHAR(16) NOT NULL CHECK (dispatch_mode IN ('IMMEDIATE', 'DELAYED_5M')),
    status VARCHAR(24) NOT NULL CHECK (status IN ('PENDING', 'SENT', 'SIMULATED', 'FAILED')),
    scheduled_for TIMESTAMP WITH TIME ZONE NOT NULL,
    sent_at TIMESTAMP WITH TIME ZONE,
    subject VARCHAR(255),
    summary VARCHAR(1000),
    error_message VARCHAR(500),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    UNIQUE (event_id, channel)
);

CREATE INDEX IF NOT EXISTS idx_alert_notifications_org_created
    ON alert_notifications (organization_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_alert_notifications_due
    ON alert_notifications (status, scheduled_for);

CREATE TABLE IF NOT EXISTS blocked_entities (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_type VARCHAR(16) NOT NULL CHECK (target_type IN ('USER', 'IP')),
    target_value VARCHAR(128) NOT NULL,
    reason VARCHAR(500),
    blocked_by VARCHAR(64) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    unblocked_at TIMESTAMP WITH TIME ZONE,
    unblocked_by VARCHAR(64)
);

CREATE INDEX IF NOT EXISTS idx_blocked_entities_org_active
    ON blocked_entities (organization_id, active, created_at DESC);
