# Development setup

## Prerequisites

- Docker Desktop/Engine and Compose v2 for the local control plane
- Java 21+ and Maven 3.9+ for the API
- Node.js 20+ for the frontend
- Python 3.12+ for connector development

## Start the local control plane

```bash
cp .env.example .env
openssl rand -base64 36
openssl rand -base64 32
```

Generate different values for `POSTGRES_PASSWORD`, `JWT_SECRET`, and `MFA_ENCRYPTION_KEY`; the MFA key must decode from base64 to exactly 32 bytes. Store them in `.env`, which is ignored by Git. Production must also set `IDSF_SESSION_COOKIE_SECURE=true` (the local Compose stack disables Secure only for its loopback HTTP URLs). Then:

```bash
docker compose -f infra/docker-compose.yml --env-file .env up --build
```

This local-only stack starts PostgreSQL, the Spring API, and the dashboard. It does not start a monitored database or simulate real customer traffic. Register an organization using the dashboard.

The database container runs migrations on first initialization only. Existing volumes require each unapplied migration, including V2, V3, [V4__postgres_audit_monitoring.sql](../database/migrations/V4__postgres_audit_monitoring.sql), [V5__organization_retention_enforcement.sql](../database/migrations/V5__organization_retention_enforcement.sql), [V6__connector_events_to_monitored_events.sql](../database/migrations/V6__connector_events_to_monitored_events.sql), [V7__deterministic_event_evaluation.sql](../database/migrations/V7__deterministic_event_evaluation.sql), [V8__explicit_insufficient_evidence.sql](../database/migrations/V8__explicit_insufficient_evidence.sql), and [V9__query_threat_indicators.sql](../database/migrations/V9__query_threat_indicators.sql), to be applied with the operator's migration procedure.

Login and organization registration are rate-limited per source address using short-lived keyed hashes. Configure trusted reverse-proxy address handling at the deployment edge; IDSF does not trust caller-supplied forwarding headers. Human sessions are signed JWTs in HttpOnly, SameSite=Strict cookies, and the frontend sends credentialed requests only to configured CORS origins. Organization owners and admins must enroll an authenticator-app TOTP before accessing tenant APIs. The encrypted MFA seed uses `MFA_ENCRYPTION_KEY`; back it up securely because losing it prevents existing MFA accounts from authenticating.

Organization retention defaults to 365 days and owners/admins may select 30–365 days. The scheduled job is disabled unless `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`; `IDSF_RETENTION_DRY_RUN=true` (default) reports counts without deleting. Preview and legal-hold controls are in **Organization Settings → Data Retention**. A legal hold always pauses deletion.

## Run individual services

Start the API after applying all required migrations in [database/migrations](../database/migrations/) to a local PostgreSQL database and set `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD`, and a random `IDSF_JWT_SECRET` of at least 32 bytes:

```bash
cd backend
mvn spring-boot:run
```

The earlier ML experiment is not part of this tenant-aware stack; do not send customer event metadata to it.

For frontend development:

```bash
cd frontend
npm ci
npm run dev
```

For connector development and approved PostgreSQL log-file monitoring, see [connector-operator.md](operations/connector-operator.md). The connector reads only an explicitly mounted local log file and never opens a PostgreSQL connection.

## Local API

- Dashboard: http://localhost:5173
- Backend: http://localhost:8080
- Health: http://localhost:8080/api/health

## Test

```bash
cd backend && mvn test
cd ../frontend && npm test && npm run build
cd ../connector && python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest && pytest
```

All tests use local services, H2, or mocked transport. No test connects to an external database.
