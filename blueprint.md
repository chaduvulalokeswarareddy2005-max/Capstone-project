# IDSF (Intelligent Database Security Framework) — Complete Blueprint

## 1. High-Level System Architecture

IDSF is a multi-tenant database security control plane composed of an outbound log-monitoring connector, a Spring Boot evaluation & response backend, a PostgreSQL control-plane database, a Nodemailer SMTP microservice, a React/Vite dashboard, and an optional Isolation Forest ML helper.

```mermaid
flowchart LR
    PGLog["PostgreSQL Logs (postgresql.json / csvlog / pgaudit)"] --> Conn["Python Connector (:8081)"]
    Scripts["Test & Manual Injectors (inject_query.py / send_test_rounds.py)"] --> PGLog
    Conn -->|"HTTPS / HTTP + Bearer Token (Normalized Metadata, clientAddr, Indicators)"| API["Spring Boot Backend (:8080)"]
    Browser["Admin / Analyst Browser"] -->|"UI (:5173)"| FE["React + Nginx Frontend (:5173)"]
    FE -->|"REST API + HttpOnly JWT Cookie"| API
    API -->|"Auth + IP Block Check (AuthRateLimitFilter -> JwtAuthFilter -> MfaRequiredFilter)"| Ctrl["Controllers & Services"]
    Ctrl -->|"JDBC / JPA"| DB[("Control-Plane PostgreSQL (:5433 -> :5432)")]
    Ctrl -->|"5-Class Detection + Risk + AutoResponseService"| Resp["Auto Actions & Repeat Escalation (Query / User / IP)"]
    Ctrl -->|"POST /send (:8090)"| Mailer["Nodemailer Service (:8090)"]
    Mailer -->|"SMTP TLS (:587)"| Gmail["Gmail / Outlook SMTP"]
    API -.->|"Optional Fallback"| ML["ML Service Isolation Forest"]
```

---

## 2. Runtime Services & Ports ([docker-compose.yml](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/infra/docker-compose.yml), [connector/docker-compose.yml](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/connector/docker-compose.yml))

| Service / Container | Stack | Port | Role |
|---|---|---|---|
| `idsf-control-plane-postgres-1` | PostgreSQL 16 Alpine | `127.0.0.1:5433->5432` | Control-plane schema (`V1`–`V11`), events, detections, policies, blocklists, audit logs |
| `idsf-control-plane-backend-1` | Java 21 / Spring Boot 3.4.5 | `127.0.0.1:8080->8080` | Auth/MFA/IP filters, connector ingestion, 5-class detection, risk scoring, auto-response, REST APIs |
| `idsf-control-plane-mailer-1` | Node 22 + Nodemailer | `127.0.0.1:8090->8090` | HTTP `GET /health` & `POST /send` SMTP relay (`smtp.gmail.com:587`) |
| `idsf-control-plane-frontend-1` | React + Vite + Nginx | `127.0.0.1:5173->80` | Multi-tenant security dashboard |
| `connector-idsf-connector-1` | Python 3.12 FastAPI | `127.0.0.1:8081->8081` | Outbound-only log tailer (`postgresql.json`), SQLite queue, literal masker, indicator extractor |
| `idsf-test-postgres` | PostgreSQL 16 | `127.0.0.1:15433->5432` | Synthetic PostgreSQL target writing `jsonlog` files to [connector/postgres-logs/](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/connector/postgres-logs) |

---

## 3. Repository Directory Structure

```text
Capstone Project/
├── .env / .env.example                 # Secrets & SMTP / Twilio / DB env vars (.env gitignored)
├── infra/
│   └── docker-compose.yml              # Control-plane stack (postgres, mailer, backend, frontend)
├── database/migrations/
│   ├── V1__init.sql                    # Core users, system_settings, events, detections, risk, response, audit
│   ├── V2__tenant_connector_foundation.sql
│   ├── V3__authentication_hardening.sql
│   ├── V4__postgres_audit_monitoring.sql
│   ├── V5__organization_retention_enforcement.sql
│   ├── V6__connector_events_to_monitored_events.sql
│   ├── V7__deterministic_event_evaluation.sql
│   ├── V8__explicit_insufficient_evidence.sql
│   ├── V9__query_threat_indicators.sql
│   ├── V10__alerts_notifications_and_blocklist.sql
│   └── V11__automatic_response_and_escalation.sql
├── connector/
│   ├── docker-compose.yml              # Connector container + read-only log mount
│   ├── test-postgres-compose.yml       # Optional synthetic target Postgres
│   ├── app/main.py                     # FastAPI daemon, SQLite WAL queue, enrollment/heartbeat/delivery
│   ├── app/postgres_audit.py           # pgaudit/csvlog/jsonlog parser, literal sanitizer, IP & indicator extraction
│   └── tests/test_connector.py         # Pytest unit tests + fixtures
├── backend/
│   ├── pom.xml                         # Spring Boot, JPA, JDBC, Security, Mail, JWT, H2 test dependencies
│   └── src/main/java/com/idsf/
│       ├── config/                     # IdsfProperties, ScoringConstants, SecurityConfig
│       ├── controller/                 # Auth, Tenant, Connector, Events, Alerts, Settings, Blocklist, ResponsePolicy, Retention, Audit, Health
│       ├── dto/                        # EventSummaryDto, EventDetailDto, LoginRequest/Response, AuditLogDto
│       ├── entity/                     # ThreatClass, RiskBand, RecommendedAction, EvidenceSufficiency, JPA entities
│       ├── prioritization/             # ClassicalPrioritizer, QaoaClient
│       ├── repository/                 # Spring Data JPA repositories
│       ├── security/                   # ClientIpResolver, AuthRateLimitFilter, JwtAuthFilter, MfaRequiredFilter, TotpService
│       └── service/                    # DeterministicEventEvaluator, QueryIndicatorDetector, AutoResponseService, BlockedEntityService, AlertNotificationService, PortalIpSecurityService, RetentionCleanupService
├── mailer/
│   ├── server.js                       # Node HTTP server -> Nodemailer SMTP transport
│   └── package.json
├── frontend/src/
│   ├── api/client.ts                   # Typed fetch wrapper + X-Organization-ID header
│   ├── auth/AuthContext.tsx            # Auth session + active org context
│   ├── components/                     # Layout.tsx, EventTable.tsx, ui.tsx
│   ├── demo/mock.ts                    # Offline demo API mock (VITE_DEMO_MODE=true)
│   └── pages/                          # Overview, Events, EventDetail, Alerts, Databases, Audit, AlertSettings, DataRetention, Login
├── ml-service/                         # Python FastAPI Isolation Forest service (auxiliary)
└── scripts/
    ├── inject_query.py                 # Interactive / CLI manual query injector
    ├── send_test_rounds.py             # Preset 5-class batch test injector
    ├── generate_sample_queries.py      # Sample query generator
    └── start-stack-mac.sh / start-connector-mac.sh / verify-phase1.sh
```

---

## 4. Database Schema Blueprint (`V1`–`V11`)

### Entity-Relationship Overview

```mermaid
erDiagram
    organizations ||--o{ organization_memberships : "has"
    users ||--o{ organization_memberships : "joins"
    organizations ||--o{ monitored_databases : "owns"
    monitored_databases ||--o{ connector_registrations : "paired_with"
    monitored_databases ||--o{ connector_events : "receives"
    connector_events ||--o| monitored_events : "canonicalizes_to"
    monitored_events ||--o{ detection_results : "evaluated_by"
    detection_results ||--o{ risk_assessments : "scored_in"
    risk_assessments ||--o{ response_decisions : "decided_in"
    monitored_events ||--o{ auto_response_actions : "executes"
    organizations ||--|| organization_alert_settings : "configures"
    organizations ||--|| organization_response_policies : "configures"
    organizations ||--o{ alert_notifications : "dispatches"
    organizations ||--o{ blocked_entities : "enforces"
    organizations ||--o{ tenant_audit_logs : "audits"
```

### Complete Table Inventory (PostgreSQL)

#### A. Multi-Tenancy, Auth & Governance (`V1`, `V2`, `V3`, `V5`)
- **`users`**: `id (UUID PK)`, `username (UNIQUE)`, `password_hash`, `role ('ADMIN'|'ANALYST'|'AUDITOR')`, `enabled`, `mfa_secret_encrypted`, `mfa_enabled`, `mfa_last_used_step`, `created_at`
- **`organizations`**: `id (UUID PK)`, `name`, `retention_days (30..365, default 365)`, `legal_hold`, `created_at`
- **`organization_memberships`**: `(organization_id, user_id) PK`, `role ('OWNER'|'ADMIN'|'ANALYST'|'AUDITOR')`, `created_at`
- **`organization_invitations`**: `id`, `organization_id`, `invited_username`, `role`, `token_hash (CHAR(64) UNIQUE)`, `expires_at`, `accepted_at`, `created_by`, `created_at`
- **`auth_rate_limit_buckets`**: `limit_key (CHAR(64) PK)`, `window_started_at`, `attempts`, `updated_at`
- **`system_settings`**: `id=1 CHECK`, `enforcement_enabled`, `response_mode ('RECOMMENDATION_ONLY'|'ENFORCEMENT')`, `updated_at`, `updated_by`
- **`audit_logs`**: Global auth/system logs (`id`, `organization_id`, `actor_id`, `actor_username`, `action`, `resource_type`, `resource_id`, `details JSONB`, `created_at`)
- **`tenant_audit_logs`**: Org-scoped audit trail (`id`, `organization_id`, `actor_id`, `actor_username`, `action`, `resource_type`, `resource_id`, `details JSONB`, `created_at`)

#### B. Database Onboarding & Connector Ingestion (`V2`, `V4`, `V6`, `V9`, `V11`)
- **`monitored_databases`**: `id`, `organization_id`, `name`, `database_type ('POSTGRESQL')`, `state ('PENDING_SETUP'|'CONNECTED'|'MONITORING'|'DEGRADED'|'DISABLED'|'ERROR')`, `authorization_confirmed`, `authorization_reference`, `raw_query_collection_enabled`, `retention_days`, `retention_enforced_after`, `created_at`
- **`connector_enrollment_tokens`**: `id`, `organization_id`, `database_id`, `token_hash`, `expires_at`, `consumed_at`, `created_by`, `created_at`
- **`connector_registrations`**: `id`, `organization_id`, `database_id`, `credential_hash`, `previous_credential_hash`, `previous_credential_expires_at`, `version`, `status ('ACTIVE'|'REVOKED')`, `monitoring_status`, `last_log_file`, `last_log_offset`, `last_event_at`, `parsing_error_count`, `log_gap_count`, `duplicate_event_count`, `configuration_change_count`, `enrolled_at`, `last_heartbeat_at`, `revoked_at`
- **`connector_events`**: `id`, `organization_id`, `database_id`, `connector_id`, `event_time`, `received_at`, `normalized_query_metadata (<=2000)`, `db_role`, `masked_values JSONB`, `actor`, `database_name`, `object_type`, `object_name`, `operation_type`, `query_evidence`, `client_addr (V11)`, `session_id (V11)`

#### C. Event Pipeline: Evaluation, Risk & Response (`V1`, `V6`, `V7`, `V8`, `V9`)
- **`monitored_events`**: `id`, `organization_id`, `database_id`, `connector_id`, `connector_event_id (UNIQUE)`, `source_database`, `db_user`, `db_role`, `session_id`, `client_addr`, `asset_name`, `asset_sensitivity`, `object_type`, `operation_type`, `normalized_query_metadata`, `query_evidence`, `event_time`, `ingested_at`, `fixture_label`
- **`detection_results`**: `id`, `event_id`, `threat_class ('UNKNOWN'|'BENIGN'|'SQL_INJECTION'|'NOSQL_INJECTION'|'ABNORMAL_QUERY'|'PRIVILEGE_ABUSE')`, `evidence_sufficiency ('INSUFFICIENT'|'SUPPORTED_RULE_MATCH'|'NO_INDICATORS_MATCHED')`, `rule_score`, `anomaly_score`, `combined_score`, `model_version ('rules-v1')`, `rule_id`, `explanation`, `created_at`
- **`risk_assessments`**: `id`, `event_id`, `detection_id`, `role_factor`, `anomaly_factor`, `asset_sensitivity`, `impact_factor`, `risk_score (0..1)`, `risk_band ('LOW'|'MEDIUM'|'HIGH'|'CRITICAL')`, `evaluation_version`, `created_at`
- **`response_decisions`**: `id`, `event_id`, `risk_id`, `recommended_action ('MONITOR'|'ALERT_ADMINISTRATOR'|'RESTRICT_SESSION'|'BLOCK_QUERY'|'ROLL_BACK_TRANSACTION')`, `enforcement_enabled`, `executed`, `rationale`, `evaluation_version`, `created_at` (`CHECK executed = FALSE OR enforcement_enabled = TRUE`)

#### D. Alerting, Auto-Response Policies & Blocklist (`V10`, `V11`)
- **`organization_alert_settings`**: `organization_id PK`, `alert_email`, `mobile_number`, `email_enabled`, `sms_enabled`, `whatsapp_enabled`, `medium_delay_minutes (1..60)`, `updated_by`, `updated_at`
- **`alert_notifications`**: `id`, `organization_id`, `event_id (nullable)`, `threat_class`, `risk_band`, `risk_score`, `channel ('EMAIL'|'SMS'|'WHATSAPP')`, `recipient`, `dispatch_mode ('IMMEDIATE'|'DELAYED_5M')`, `status ('PENDING'|'SENT'|'SIMULATED'|'FAILED')`, `scheduled_for`, `sent_at`, `subject`, `summary`, `error_message`, `created_at`
- **`organization_response_policies`**: `organization_id PK`, `auto_response_enabled`, `auto_block_sql_injection`, `auto_block_nosql_injection`, `auto_rollback_privilege_abuse`, `auto_block_abnormal_high`, `query_repeat_threshold (default 2)`, `user_repeat_threshold (default 3)`, `ip_repeat_threshold (default 3)`, `window_minutes (default 15)`, `updated_by`, `updated_at`
- **`blocked_entities`**: `id`, `organization_id`, `target_type ('USER'|'IP'|'QUERY')`, `target_value`, `reason`, `blocked_by`, `active`, `auto_blocked`, `trigger_count`, `source_event_id`, `created_at`, `unblocked_at`, `unblocked_by`
- **`auto_response_actions`**: `id`, `organization_id`, `event_id`, `threat_class`, `risk_band`, `risk_score`, `action_taken`, `executed`, `db_user`, `client_addr`, `query_pattern`, `auto_blocked_targets`, `trigger_reason`, `created_at`

---

## 5. Security, Detection, Scoring & Response Flow

### A. HTTP Authentication & IP Security Pipeline
1. [ClientIpResolver.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/security/ClientIpResolver.java) extracts normalized client IP (`X-Forwarded-For` -> `X-Real-IP` -> `request.getRemoteAddr()`, normalizing `::1` and `::ffff:`).
2. [AuthRateLimitFilter.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/security/AuthRateLimitFilter.java):
   - Checks `PortalIpSecurityService.isIpBlocked(clientIp)` against `blocked_entities` (`target_type = 'IP' AND active = TRUE`). Blocked IPs receive **`HTTP 403 Forbidden`** on `/api/auth/login`, `/api/organizations/register`, and `/api/auth/mfa/**`.
   - Enforces DB-backed HMAC-hashed rate limits (`login`: 10/15m, `registration`: 5/1h, `mfa`: 6/5m).
3. [AuthController.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/controller/AuthController.java) + [PortalIpSecurityService.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/service/PortalIpSecurityService.java):
   - Logs `clientIp` on every `LOGIN_SUCCESS` and `LOGIN_FAILED` into `audit_logs` & `tenant_audit_logs`.
   - Automatically adds an `IP` block only after **>= 3 failed attempts** within the configured window (since last successful login or Admin unblock), and sends an immediate email alert.

### B. Five-Class Detection & Risk Scoring ([DeterministicEventEvaluator.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/service/DeterministicEventEvaluator.java), [ScoringConstants.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/config/ScoringConstants.java))

- **Priority Ranking**: `SQL_INJECTION` (0) > `NOSQL_INJECTION` (1) > `PRIVILEGE_ABUSE` (2) > `ABNORMAL_QUERY` (3) > `BENIGN` / `UNKNOWN` (4).
- **Risk Score Formula (0–1 scale)**:
  $$\text{riskScore} = 0.20 \cdot \text{roleFactor} + 0.30 \cdot \text{evidenceConfidence} + 0.20 \cdot \text{assetSensitivity} + 0.30 \cdot \text{impactFactor}$$
  *(With `ABNORMAL_QUERY` capped at `<= 0.72` so SQLi / NoSQLi / Privilege Abuse lead alert rankings.)*
- **Risk Bands**: `LOW` (`< 0.25`), `MEDIUM` (`0.25–0.49`), `HIGH` (`0.50–0.74`), `CRITICAL` (`>= 0.75`).

### C. Class/Risk Actions & Repeat-Offender Escalation ([ResponsePolicyEngine.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/service/ResponsePolicyEngine.java), [AutoResponseService.java](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/backend/src/main/java/com/idsf/service/AutoResponseService.java))

1. **Single-Event Response**:
   - `SQL_INJECTION` -> `BLOCK_QUERY`
   - `NOSQL_INJECTION` -> `BLOCK_QUERY` (`risk >= 0.70`) / `ALERT_ADMINISTRATOR`
   - `PRIVILEGE_ABUSE` -> `ROLL_BACK_TRANSACTION` (`risk >= 0.70`) / `RESTRICT_SESSION`
   - `ABNORMAL_QUERY` -> `RESTRICT_SESSION` (`risk >= 0.70`) / `ALERT_ADMINISTRATOR`
   - `BENIGN` / `UNKNOWN` -> `MONITOR`
2. **Repeat-Offender Escalation** (sliding window `MAX(now - windowMinutes, latestUnblockedAt)`):
   - Same normalized query pattern repeats `>= queryRepeatThreshold` (default **2**) -> auto-blocks `QUERY` in `blocked_entities`
   - Same `db_user` repeats threats `>= userRepeatThreshold` (default **3**) -> auto-blocks `USER` in `blocked_entities`
   - Same `client_addr` repeats threats `>= ipRepeatThreshold` (default **3**) -> auto-blocks `IP` in `blocked_entities`
   - Future events matching an active `USER`, `IP`, or `QUERY` block execute `BLOCK_QUERY` immediately.
   - Admins can manually block or unblock any `USER`, `IP`, or `QUERY` in **Alerting & blocks** or **Event detail**.

> [!NOTE]
> The connector reads logs read-only (`outboundOnly: true`, `queryExecution: disabled`), so automatic responses & blocks execute inside the IDSF Control Plane (decisions, blocklists, emails, dashboard flags, and generated `pg_hba.conf` / `ALTER ROLE ... NOLOGIN;` rules) while HTTP auth blocking rejects blocked IPs at the Spring Security filter with `HTTP 403`.

---

## 6. REST API Endpoints & Frontend Pages

### Backend REST APIs (`/api/**`)
- **Auth**: `POST /api/auth/login`, `GET /api/auth/session`, `POST /api/auth/logout`, `POST /api/auth/mfa/enroll`, `POST /api/auth/mfa/confirm`
- **Multi-Tenant & Databases**: `POST /api/organizations/register`, `GET /api/organizations`, `POST /api/organizations/{orgId}/invitations`, `POST /api/organizations/invitations/accept`, `GET/POST /api/organizations/{orgId}/databases`, `POST /api/organizations/{orgId}/databases/{dbId}/enrollment`, `GET /api/organizations/{orgId}/connectors`, `POST /api/organizations/{orgId}/connectors/{connId}/revoke`
- **Connector Wire**: `POST /api/connectors/enroll`, `POST /api/connectors/heartbeat`, `POST /api/connectors/events`, `POST /api/connectors/rotate`
- **Monitoring**: `GET /api/events`, `GET /api/events/{id}`, `GET /api/alerts`, `GET /api/audit`, `GET /api/health`
- **Alerting, Auto-Response & Blocklist**: `GET/PUT /api/organizations/{orgId}/alert-settings`, `POST /api/organizations/{orgId}/alert-settings/test`, `GET /api/organizations/{orgId}/alert-notifications`, `GET/PUT /api/organizations/{orgId}/response-policy`, `GET/POST /api/organizations/{orgId}/blocklist`, `DELETE /api/organizations/{orgId}/blocklist/{blockId}`, `POST /api/organizations/{orgId}/blocklist/unblock-target`
- **Data Retention**: `GET/PATCH /api/organizations/{orgId}/data-retention`, `POST /api/organizations/{orgId}/data-retention/legal-hold`, `GET /api/organizations/{orgId}/data-retention/preview`

### Frontend Routes ([App.tsx](file:///Users/chaduvulalokeswarareddy/Projects/Capstone%20Project/frontend/src/App.tsx))
- `/login` — Sign-in screen
- `/overview` — Security KPIs, 24h activity chart, priority queue, threat class distribution
- `/events` & `/events/:id` — Monitored query events (with IP, response status) and event drilldown (score breakdown + block/unblock controls)
- `/alerts` — Threat-ranked alerts (`SQLi > NoSQLi > Privilege > Abnormal`)
- `/databases` — PostgreSQL source registration, enrollment tokens, connector health & revocation
- `/audit` — Searchable org audit log (`LOGIN_SUCCESS`, `LOGIN_FAILED` with IP, `AUTO_*_BLOCKED`, etc.)
- `/settings/alerts` — Email/SMS/WhatsApp config, 4 selectable test alerts, Auto-response policy thresholds, User/IP/Query blocklist + Unblock controls, execution & delivery logs
- `/settings/data-retention` — Retention window (30–365 days), legal hold, cleanup preview
