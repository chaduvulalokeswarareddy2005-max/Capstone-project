# Intelligent Database Security Framework (IDSF)

IDSF is a multi-tenant control-plane foundation for customer-authorized PostgreSQL monitoring. Each customer has an organization workspace and deploys an outbound-only connector inside its own network. The control plane does not open a connection to customer databases and never stores their database passwords.

## Current scope

Phases A–C provide organization/membership isolation, written-authorization attestation, one-time connector enrollment, revocation, outbound heartbeats, and PostgreSQL audit-log collection from an explicitly configured read-only local file mount. The connector does not connect to a PostgreSQL server; customer credentials remain in the customer environment. Only masked, normalized event metadata is sent to IDSF.

Only PostgreSQL is in scope. No other database type is currently supported. Events contain normalized actor/database/object/operation metadata and query shape, not raw query text or values. IDSF does not execute submitted queries or perform enforcement actions.

## Repository

```text
backend/                 Spring Boot API, tenant authorization, connector API
connector/               Customer-side Docker connector and durable SQLite queue
database/migrations/     PostgreSQL control-plane schema migrations
frontend/                React + TypeScript organization-aware dashboard shell
infra/                   Local control-plane Compose stack
docs/architecture/       Architecture and data-flow design
docs/security/            Threat model and privacy/retention policy
docs/operations/          Incident response and customer/operator guides
ml-service/              Earlier experimental service; not included in the tenant-aware monitoring stack
```

## Safety and security controls

- Organization membership and role are checked for every tenant-scoped endpoint.
- Connector credentials are random, stored centrally only as SHA-256 hashes, and can be rotated or revoked.
- Enrollment tokens are one-time, short-lived, and stored as hashes.
- Connector state, log cursor, deduplication index, and durable event queue remain in the customer environment.
- PostgreSQL log files are read only from an explicitly configured local mount. Raw-query collection is disabled; literals are masked before the durable event queue and before any outbound request.
- Query execution and enforcement are disabled; enforcement setting changes are rejected.
- Passwords and connector tokens are not logged. Event inputs reject raw literals, email-like values, and non-redacted sensitive-value fields.

## Local control plane

Prerequisites: Docker Engine/Desktop with Compose v2, Node.js 20+ (for frontend development), and Java 21+/Maven 3.9+ (for backend development).

```bash
cp .env.example .env
openssl rand -base64 36
openssl rand -base64 32
```

Generate separate values for `POSTGRES_PASSWORD`, `JWT_SECRET`, and `MFA_ENCRYPTION_KEY` (the last command produces the required base64-encoded 32-byte MFA key) and put them in the ignored `.env` file. Do not copy the example placeholders into a shared environment. Browser sessions use HttpOnly, SameSite=Strict cookies; never expose or store JWTs in browser storage. Organization owners and admins must enable authenticator-app TOTP on their first sign-in. Then run:

```bash
docker compose -f infra/docker-compose.yml --env-file .env up --build
```

The Compose stack is for local development. The control-plane database is bound to loopback; production deployment requires an HTTPS edge, managed secret storage, operational monitoring, backup, and the procedures in [docs/operations/incident-response.md](docs/operations/incident-response.md).

| Component | Local URL |
| --- | --- |
| Dashboard | http://localhost:5173 |
| API health | http://localhost:8080/api/health |
| Control-plane PostgreSQL | 127.0.0.1:5432 |

Use **Register an organization** on the login screen to create the first owner account. There are no pre-provisioned demo users. Passwords must be at least 14 characters. New organizations default to 365 days of retention. Cleanup is disabled by default; enabling it requires `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`, while `IDSF_RETENTION_DRY_RUN=true` continues to prevent deletions. Existing PostgreSQL volumes do not receive Docker init scripts again; apply each unapplied migration, including [V2__tenant_connector_foundation.sql](database/migrations/V2__tenant_connector_foundation.sql), [V3__authentication_hardening.sql](database/migrations/V3__authentication_hardening.sql), [V4__postgres_audit_monitoring.sql](database/migrations/V4__postgres_audit_monitoring.sql), [V5__organization_retention_enforcement.sql](database/migrations/V5__organization_retention_enforcement.sql), [V6__connector_events_to_monitored_events.sql](database/migrations/V6__connector_events_to_monitored_events.sql), [V7__deterministic_event_evaluation.sql](database/migrations/V7__deterministic_event_evaluation.sql), [V8__explicit_insufficient_evidence.sql](database/migrations/V8__explicit_insufficient_evidence.sql), and [V9__query_threat_indicators.sql](database/migrations/V9__query_threat_indicators.sql), through your normal migration process when upgrading.

## Customer connector

The connector is deployed separately in the customer's environment. Follow [the customer administrator guide](docs/operations/customer-admin.md) to record authorization and register a PostgreSQL database, then [the connector operator guide](docs/operations/connector-operator.md) to enroll and run the connector.

Configure PostgreSQL audit logging only after written customer approval and DBA review. IDSF does not install extensions, change PostgreSQL configuration, create users, or execute database queries. See [the customer administrator guide](docs/operations/customer-admin.md) and [the connector operator guide](docs/operations/connector-operator.md) for log formats and read-only mounts. Do not connect to external/company databases during development.

## Tests

```bash
cd backend && mvn test
cd ../frontend && npm test && npm run build
cd ../connector && python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest && pytest
```

The tests use local H2, mocked HTTP transport, and synthetic log fixtures only. They do not connect to any external database.

## Phase roadmap

- **A — Tenant/security foundation:** implemented in this change.
- **B — Customer connector and outbound transport:** implemented with one-time enrollment, credential rotation, and durable queue.
- **C — PostgreSQL audit/log collection:** implemented for pgaudit text, PostgreSQL CSV log, and JSON log files. Raw query text and query execution are not supported. Tenant-scoped retention configuration, legal hold, preview, and scheduled cleanup are implemented; actual deletion remains disabled by default.
- **D — Operations dashboard:** partially implemented. D1 exposes tenant-scoped canonical connector events; D2A adds deterministic, explainable `rules-v1` evaluation, 0–1 weighted risk scores/bands, evidence-sufficiency qualification, and advisory-only recommendations. All five classes (`BENIGN`, `SQL_INJECTION`, `NOSQL_INJECTION`, `ABNORMAL_QUERY`, `PRIVILEGE_ABUSE`) are assigned from query evidence; `UNKNOWN` is used only when there is nothing to evaluate. See [docs/detection-rules.md](docs/detection-rules.md). No ML inference, automated response, or proof of benign/malicious intent is claimed. Organization Settings → Data Retention is available to owners/admins; team management, alert triage and reporting remain future work. The dashboard now includes an Overview page and a Databases & connectors page (register databases, issue enrollment tokens, monitor and revoke connectors).

See the architecture and security documents in `docs/` for full design, trust boundaries, known limitations, retention assumptions, and response procedures.


## Demo mode (no backend required)

To present the interface without running Docker, Java or PostgreSQL:

```bash
cd frontend
npm install
VITE_DEMO_MODE=true npm run dev
```

Open http://localhost:5173 and sign in with any username and password. Demo mode uses generated sample data, is clearly marked "Demo data" in the top bar, and is never enabled unless `VITE_DEMO_MODE=true` is set at build time.
