# API reference: tenant and connector foundation

Base URL: `https://<trusted-IDSF-host>` in deployments; HTTP localhost is permitted only for development.

Human sessions use an HttpOnly, SameSite=Strict `IDSF_SESSION` cookie set by login or organization registration. The JWT is never returned in JSON or stored in browser storage. Browser requests include credentials and are restricted to configured CORS origins. Organization owners and admins must enable authenticator-app TOTP before accessing tenant APIs. Login, signup, and MFA operations are rate-limited per source address. Tenant-scoped user operations also require `X-Organization-ID: <organization UUID>`; the server validates current membership and role, and the client-supplied organization ID is never itself an authorization grant.

## User and tenant API

| Method | Path | Access / effect |
| --- | --- | --- |
| POST | `/api/organizations/register` | Public registration; creates first owner, issues an HttpOnly session cookie, and requires MFA setup |
| POST | `/api/auth/login` | Public login; requires TOTP for users with MFA enabled |
| GET | `/api/auth/session` | Authenticated cookie session status |
| POST | `/api/auth/logout` | Clears the HttpOnly session cookie |
| POST | `/api/auth/mfa/enroll` | Authenticated user; confirms password and returns one-time TOTP provisioning data |
| POST | `/api/auth/mfa/confirm` | Authenticated user; verifies initial TOTP code and enables MFA |
| GET | `/api/organizations` | Authenticated memberships for the caller |
| POST | `/api/organizations/{orgId}/invitations` | Owner/admin; invite an existing IDSF username; 24-hour one-use token returned once |
| POST | `/api/organizations/invitations/accept` | Authenticated invitee accepts its token |
| POST | `/api/organizations/{orgId}/databases` | Owner/admin; PostgreSQL only; requires written authorization confirmation and reference; accepts no credentials |
| GET | `/api/organizations/{orgId}/databases` | Organization member |
| GET | `/api/organizations/{orgId}/settings/data-retention` | Owner/admin; returns the organization retention period, legal hold and enforcement state |
| PATCH | `/api/organizations/{orgId}/settings/data-retention` | Owner/admin; sets organization retention to 30–365 days; records old/new values and actor in tenant audit |
| PUT | `/api/organizations/{orgId}/settings/data-retention/legal-hold` | Owner/admin; enables or removes legal hold; audited |
| GET | `/api/organizations/{orgId}/settings/data-retention/preview` | Owner/admin; dry-run counts by record type; never deletes |
| POST | `/api/organizations/{orgId}/databases/{databaseId}/enrollment` | Owner/admin; issues one-time enrollment token expiring in 15 minutes |
| GET | `/api/organizations/{orgId}/connectors` | Organization member; includes version, monitoring health, log position, last event, parse errors and gaps |
| POST | `/api/organizations/{orgId}/connectors/{connectorId}/revoke` | Owner/admin; revokes immediately |
| GET | `/api/events`, `/api/alerts` | Member; requires `X-Organization-ID`, only returns rows owned by that organization |
| GET | `/api/events/{eventId}` | Member; returns details only when the event belongs to the selected organization |
| GET | `/api/audit` | Owner/admin/auditor; tenant audit rows only |
| PATCH | `/api/settings` | Rejected; enforcement remains disabled |

Database registration records the customer's authorization attestation and reference only. The API has no database host, username, or password fields.

## Connector API

These routes are exempt from browser JWT security because they authenticate their own connector bearer credential. Credentials are scoped to one registered organization/database/connector tuple.

| Method | Path | Access / effect |
| --- | --- | --- |
| POST | `/api/connectors/enroll` | Public with a valid unused enrollment token; consumes token and returns connector ID plus one-time bearer credential |
| POST | `/api/connectors/heartbeat` | Active connector credential; updates version, health and log cursor |
| POST | `/api/connectors/events` | Active connector credential; accepts up to 500 normalized events, idempotently |
| POST | `/api/connectors/rotate` | Active connector credential; rotates credentials with a 10-minute old-credential recovery window |

Each event carries `eventId`, `eventTime`, `actor`, `databaseName`, `objectType`, `objectName`, `operationType`, `normalizedQueryMetadata`, `dbRole`, and `maskedSensitiveValues`. Organization, monitored-database, and connector scope are taken from the authenticated connector registration; every batch must also present the matching registered identity. Event timestamps more than five minutes in the future are rejected. Sensitive values must be exactly `[REDACTED]`; quoted literals, email-like values, long token-shaped values, and raw-query fields are rejected. No API executes query text.

After validation, ingestion records the source event in `connector_events`, transactionally materializes it into `monitored_events`, and evaluates it with deterministic `rules-v1`. The source event UUID links the canonical event to immutable ingestion evidence; duplicate deliveries do not create or overwrite the event, detection, risk, or response decision. Canonical organization, database, and connector IDs come from the authenticated registration, not request-body values. The Events and Alerts APIs return these canonical records only to members of the selected organization.

The deterministic rules classify every evaluated event into one of five classes; see [detection-rules.md](detection-rules.md). `queryEvidence` may carry `tautologyPattern`, `multipleStatements`, `destructiveOperation`, `privilegeChange` and an `indicators` array of codes (for example `NOSQL_OPERATOR`) that the connector derived from the raw query before masking. Events with no matching indicator are `BENIGN` with `evidenceSufficiency: NO_INDICATORS_MATCHED`; matches report `SUPPORTED_RULE_MATCH`, which records rule evidence only and does not prove malicious intent. `UNKNOWN`/`INSUFFICIENT` is used only when no operation or query text is available.

Detection and risk scores use the **0–1 scale**. `ruleScore`, `anomalyScore`, and `combinedScore` are in that range; `anomalyScore` is the highest confidence among abnormal-query heuristics (zero when none match); no statistical anomaly model runs. `modelVersion` is `rules-v1`, not an AI/ML model. Risk is `0.20 × roleFactor + 0.30 × ruleConfidenceFactor + 0.20 × assetSensitivityFactor + 0.30 × impactFactor`. Unknown asset sensitivity uses the documented neutral factor `0.50`; missing role/operation context also uses explicit neutral factors rather than changing the weights. Risk bands are Low `[0, 0.25)`, Medium `[0.25, 0.50)`, High `[0.50, 0.75)`, and Critical `[0.75, 1]`.

The score and band always reflect that weighted calculation. `riskBandQualification` is `UNQUALIFIED_INSUFFICIENT_EVIDENCE` when no supported threat rule matches, and `QUALIFIED_RULE_MATCH` when a supported rule matches. An unqualified High/Critical mathematical band is not a confirmed threat classification; the UI presents the qualification alongside the band. `evidenceSufficiency` is persisted with the detection. The rule-confidence component is stored in the legacy `anomaly_factor` database column and exposed as `ruleConfidenceFactor`.

Actions such as `MONITOR`, `ALERT_ADMINISTRATOR`, `RESTRICT_SESSION`, `BLOCK_QUERY`, and `ROLL_BACK_TRANSACTION` and repeat-offender blocklist entries are **IDSF control-plane decisions** (`Applied in IDSF` when org auto-response policy is active: blocklist entries, dashboard flags, alert emails, and generated `pg_hba.conf` / `ALTER ROLE ... NOLOGIN;` rules). The connector stays read-only and **nothing is terminated inside PostgreSQL**; the only active enforcement is `HTTP 403` on IDSF's own `/api/auth/login`, `/api/organizations/register`, and `/api/auth/mfa/**` endpoints for blocked IPs. Isolation Forest (`ml-service/`), QUBO, and QAOA are research-pipeline only and are not connected (`/api/health` reports `modelInferenceEnabled=false`, `qaoaAvailable=false`).

Connector local routes:

- `GET /health` reports enrollment/queue status, parser health, last log position/event, duplicate/parse/gap/rotation counts, without revealing credentials or log content.
- `POST /v1/events` requires the local `IDSF_LOCAL_INGEST_TOKEN` and accepts normalized metadata only.
- `POST /admin/rotate` uses the local ingest credential and rotates the stored platform credential without returning it.
- `POST /admin/re-enroll` uses the local ingest credential and a fresh, one-time enrollment token; it retains the durable event queue.

The connector reads only an explicitly configured read-only local PostgreSQL log mount. It supports pgaudit text, PostgreSQL CSV log, and JSON log formats; it does not connect to PostgreSQL, modify its configuration, install extensions, or create database users. Scheduled retention cleanup is tenant-scoped and disabled unless `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`; dry-run mode is enabled by default, and legal hold pauses deletion.
