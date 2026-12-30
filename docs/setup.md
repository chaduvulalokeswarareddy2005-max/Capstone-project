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

The database container runs migrations on first initialization only. Existing volumes require each unapplied migration (`V2` through [V12__hardening_and_alert_cooldown.sql](../database/migrations/V12__hardening_and_alert_cooldown.sql)) to be applied manually. Verify Compose mounts with `scripts/check-migrations-mounted.sh`.

Login and organization registration are rate-limited per resolved source IP (`ClientIpResolver`). By default (`IDSF_TRUSTED_PROXIES` empty), `X-Forwarded-For` and `X-Real-IP` are ignored and `request.getRemoteAddr()` is used; when the direct peer matches `IDSF_TRUSTED_PROXIES`, the right-most untrusted `X-Forwarded-For` IP is used. Repeated failed portal logins (`>= 3`) create a temporary auto-expiring IP block (`IDSF_LOGIN_BLOCK_MINUTES=15`, returning `HTTP 403` on IDSF auth endpoints with expiry timestamp), never blocking loopback or `IDSF_PORTAL_BLOCK_EXEMPT_CIDRS` (default `127.0.0.0/8,::1`; note that on Docker Desktop host requests may appear from the Docker gateway IP). Human sessions are signed JWTs in HttpOnly, SameSite=Strict cookies, and the frontend sends credentialed requests only to configured CORS origins. Organization owners and admins must enroll an authenticator-app TOTP before accessing tenant APIs. The encrypted MFA seed uses `MFA_ENCRYPTION_KEY`; back it up securely because losing it prevents existing MFA accounts from authenticating.

Organization retention defaults to 365 days and owners/admins may select 30–365 days. The scheduled job is disabled unless `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`; `IDSF_RETENTION_DRY_RUN=true` (default) reports counts without deleting. Preview and legal-hold controls are in **Organization Settings → Data Retention**. A legal hold always pauses deletion.

## Run individual services

Start the API after applying all required migrations in [database/migrations](../database/migrations/) to a local PostgreSQL database and set `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD`, and a random `IDSF_JWT_SECRET` of at least 32 bytes:

```bash
cd backend
mvn spring-boot:run
```

`ml-service/` (Isolation Forest), QUBO, and QAOA are standalone research-pipeline experiments and are **not** connected to the running stack; do not send customer event metadata to `ml-service/`. Automatic blocks and `BLOCK_QUERY` / `RESTRICT_SESSION` / `ROLL_BACK_TRANSACTION` responses are recorded in the IDSF control plane only — nothing is executed or terminated inside PostgreSQL.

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
