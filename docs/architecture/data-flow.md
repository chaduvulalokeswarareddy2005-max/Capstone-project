# Data-flow and boundary description

## PostgreSQL audit-log flow

1. An organization owner creates an account/workspace. Passwords are BCrypt-hashed; owners/admins enable TOTP before tenant API access.
2. The owner registers a PostgreSQL database only after customer authorization and stores a non-secret authorization reference.
3. An owner requests a short-lived, one-use enrollment token. The control plane stores its hash and expiry.
4. The customer-side connector submits the token over HTTPS. The API consumes it transactionally, registers a connector, stores only a hash of the generated bearer credential, and returns that credential once.
5. A customer administrator configures the connector to read a specific log file from a read-only local mount. The connector does not open a PostgreSQL socket or use database credentials.
6. The collector reads pgaudit text, PostgreSQL CSV log, or JSON log records. It normalizes timestamp/actor/database/object/operation metadata and masks literals, emails, token-like values, and configured sensitive identifiers on the customer host.
7. Malformed lines are counted and skipped. The connector persists file identity, byte offset, a hashed cursor anchor, deduplication fingerprints, and masked events in local SQLite. Rotation, copy-truncation, gaps, and parse failures contribute to health status.
8. The connector sends batches outbound to the platform. The authenticated connector identity binds every event to its registered organization/database; the API does not trust tenant IDs from log contents. The API validates timestamps and schema, stores normalized/masked source evidence in `connector_events`, and transactionally materializes an idempotent canonical row in `monitored_events` keyed by the immutable connector event UUID.
9. After canonical materialization, the same transaction evaluates the event with deterministic `rules-v1`, calculates a normalized 0–1 risk score and mathematical risk band, and persists one advisory recommendation. `GRANT`/`REVOKE` operations targeting a `ROLE` are classified as `PRIVILEGE_ABUSE` only when normalized metadata agrees; events without a supported rule are `UNKNOWN` with `INSUFFICIENT` evidence, not benign. No ML/anomaly inference is run, and the anomaly score remains zero.
10. Detection, risk, and response records are idempotent by canonical event and rules version. Partial unique indexes and deterministic record IDs prevent duplicate D2A outputs when connector deliveries retry. Event list/detail/alert APIs first scope the event to the caller's organization before returning any linked evaluation result.
11. Recommendations are advisory only: `enforcement_enabled` and `executed` remain false, and processing does not call a database, connector command, query execution, or response actuator. Risk uses `0.20 × role + 0.30 × rule confidence + 0.20 × asset sensitivity + 0.30 × impact`; unknown asset sensitivity is scored at neutral `0.50`. Bands are Low `[0,0.25)`, Medium `[0.25,0.50)`, High `[0.50,0.75)`, and Critical `[0.75,1]`. The mathematical score/band are never altered to conceal uncertainty: `riskBandQualification` marks the band unqualified when threat evidence is insufficient. Unsupported evidence recommends `MONITOR` and is excluded from Alerts.
12. Heartbeats carry connector version, monitoring health, last log position/event, and parsing/gap/duplicate/configuration counters. Connector enrollment, configuration changes, ingestion failures, retention changes, registration, and revocation are tenant-audited.

## Data deliberately absent

Customer database passwords, private keys, connection URIs, raw-query collection, SQL execution, and central-to-customer callbacks are absent. Raw text may exist in the customer's own PostgreSQL log files, but the connector does not place raw records in SQLite or send them to IDSF. No PostgreSQL configuration is changed and no extension/user is installed or created.

## Transport, retries, and retention

Non-localhost platform URLs require HTTPS with normal certificate validation. SQLite provides durable local buffering. Events are sent in bounded batches and the server deduplicates by event UUID. Temporary HTTP errors leave queued rows in place until acknowledgement. Retention is configured per organization and changes are audited; scheduled deletion is available but disabled by default and remains in dry-run mode by default. See the privacy policy for the deletion safeguards.
