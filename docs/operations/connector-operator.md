# Connector operator: deploy and operate

## Prerequisites

- Docker Engine + Compose v2 in the customer environment
- An IDSF HTTPS URL with a valid publicly trusted or customer-trusted TLS certificate
- A short-lived enrollment token from the customer's IDSF owner/admin
- A persistent, access-controlled volume for local SQLite state and a unique local ingest token
- Written authorization from the customer before configuring any real PostgreSQL log source
- A customer-approved PostgreSQL audit log file readable by the connector's container user

The connector never opens a PostgreSQL connection. It reads a configured local file from a read-only container mount. It never executes, modifies, blocks, or replays customer queries.

## Deploy and configure the local log mount

From the connector folder (or a customer-approved image registry), build the image and prepare the environment:

```bash
cd connector
cp .env.example .env
```

Set `IDSF_PLATFORM_URL`, the one-time `IDSF_ENROLLMENT_TOKEN`, and a fresh random `IDSF_LOCAL_INGEST_TOKEN` in the protected `.env` file. Never commit or log it. Keep connector state on durable customer storage and protect that volume with customer host ACLs/encryption.

Set the following according to the DBA-approved source:

- `IDSF_POSTGRES_LOG_DIRECTORY`: host directory containing only the approved log files.
- `IDSF_POSTGRES_LOG_PATH`: path to the active log file inside the container. The default container mount point is `/var/log/postgres`.
- `IDSF_POSTGRES_LOG_FORMAT`: exactly `pgaudit`, `csvlog`, or `jsonlog`.
- `IDSF_SENSITIVE_IDENTIFIERS`: optional comma-separated exact terms to mask additionally in query evidence (for example `email,ssn,phone`).

Example for a host directory `/srv/customer/postgres-audit` containing an approved CSV log:

```dotenv
IDSF_POSTGRES_LOG_DIRECTORY=/srv/customer/postgres-audit
IDSF_POSTGRES_LOG_PATH=/var/log/postgres/postgresql.csv
IDSF_POSTGRES_LOG_FORMAT=csvlog
IDSF_SENSITIVE_IDENTIFIERS=email,ssn,phone
```

The log directory is mounted read-only. Verify the file path, permissions, format, and any rotation naming with the customer DBA; do not broaden the mount to unrelated logs.

```bash
docker compose --env-file .env up --build -d
docker compose --env-file .env logs --tail=50
```

The connector binds local intake to `127.0.0.1:8081` on the host. A local approved collector may submit already-normalized metadata to `POST http://127.0.0.1:8081/v1/events`; unknown fields and raw values are rejected. The PostgreSQL log collector itself runs in the connector.

## Parsing, masking, and durable delivery

- pgaudit text, standard PostgreSQL CSV log, and JSON log are supported; unrecognized or malformed records are counted and skipped.
- Literals, numbers, email-like values, UUIDs, long token-shaped values, and common password/token assignments are masked on the customer host before any event enters the durable queue. Additional configured identifier terms are also masked.
- Tenant, monitored database, and connector IDs come from the enrolled connector identity at the control plane; log records cannot select a tenant.
- The SQLite database stores the cursor, deduplication fingerprints, and masked event queue. Protect its persistent volume as sensitive connector state. Queue records are deleted only after the control plane acknowledges delivery.
- Rotation is tracked using local file identity/inode, offset, and a hash anchor over consumed bytes. Copy-truncation and unavailable rotated files increment gap health counters. A malformed complete record advances the cursor after counting the parse error; incomplete tail bytes wait for a later poll.

## Health, outage, rotation and removal

- `GET http://127.0.0.1:8081/health` reports connector status, version, queue size, last log position, last event timestamp, parse errors, duplicates, gaps, and rotations. It never returns credentials or log contents.
- A `DEGRADED` status indicates a delivery/log error or a reported parse/gap condition. Review the error class and counters, then coordinate with the DBA for log access/format issues.
- Temporary platform failures keep rows in SQLite and retry. Event IDs are stable for a given log record and the platform deduplicates replay.
- A 401/403 indicates a credential problem. Ask an organization owner/admin to revoke and create a fresh enrollment token; do not disclose the old bearer token.
- Re-enroll without deleting the local queue by sending the new token to `POST /admin/re-enroll` with the local ingest bearer token and JSON `{"enrollment_token":"<one-time-token>"}`.
- Rotate through `POST /admin/rotate` with the local ingest bearer token. The previous platform credential remains valid for a 10-minute recovery window.
- On decommission, stop the service, revoke its registration, and securely remove the local state volume only after the customer approves queue disposal.

## Security notes

Use the official container image only after verifying its provenance. Do not expose port 8081 beyond loopback. Do not disable TLS verification or use a public ingress for the local intake endpoint. The connector never reads/writes PostgreSQL settings and does not create database users. The SQLite volume contains an active connector credential and masked monitoring events; protect it accordingly.
