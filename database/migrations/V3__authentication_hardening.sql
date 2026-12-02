ALTER TABLE users
    ADD COLUMN mfa_secret_encrypted TEXT,
    ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN mfa_last_used_step BIGINT;

CREATE TABLE auth_rate_limit_buckets (
    limit_key CHAR(64) PRIMARY KEY,
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_auth_rate_limit_updated ON auth_rate_limit_buckets(updated_at);
