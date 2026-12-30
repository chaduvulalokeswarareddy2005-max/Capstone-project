# Production architecture and phased scope

## Trust boundaries

```text
Customer PostgreSQL network
  PostgreSQL audit log ── read-only local file mount ──► IDSF Connector
                                                        │ local SQLite state,
                                                        │ cursor, masked queue
                                                        │
                                                        └── outbound HTTPS ──► IDSF API
                                                                                │
                                                                                ▼
                                                                     Tenant-scoped control plane
                                                                     PostgreSQL + dashboard shell
```

The central platform never initiates a connection to customer databases. PostgreSQL host credentials are not API fields, are not sent to IDSF, and remain in the customer network/secret vault. The connector reads only an explicitly configured local file from a read-only mount and uses HTTPS with certificate validation for non-localhost platform endpoints.

## Tenant model

- An organization is the tenant boundary.
- A user has an organization membership and a role within that organization; memberships may differ across workspaces.
- Supported membership roles are `OWNER`, `ADMIN`, `ANALYST`, and `AUDITOR`.
- A monitored database belongs to exactly one organization and is PostgreSQL-only.
- Each connector is registered against one organization and one database; its bearer credential is stored centrally only as a hash.
- Tenant event and audit rows carry an organization ID. User event/audit queries filter by that ID and first check membership.

Organization registration creates the first owner account. Invitations target an existing IDSF username; they are one-use and expire after 24 hours. Connector enrollment tokens are one-use and expire after 15 minutes. A successful enrollment returns a separate random connector credential once. Revocation invalidates it; rotation retains the prior credential for a 10-minute recovery window.

## Safety invariants

1. A monitored database registration requires explicit customer authorization and a non-secret reference supplied by an organization owner/admin.
2. No password, private key, or database connection URI is accepted or stored centrally.
3. Query execution, automatic blocking/restriction/rollback, PostgreSQL configuration mutation, extension installation, and customer database-user creation are not implemented.
4. The collector reads only local pgaudit text, PostgreSQL CSV log, or JSON log files through a configured read-only mount. Raw records never enter the connector queue or leave the customer network.
5. Connector authentication is scoped to the registered connector/database/organization tuple. Every accepted event is idempotent by event UUID; event tenant identity is derived from the authenticated registration.
6. Enforcement remains disabled. The legacy settings mutation endpoint rejects changes.
7. Retention changes are tenant-scoped and audited. No automatic event deletion job is active.

## Phases

### A — Tenant/security foundation (implemented)

Organizations, memberships, scoped roles, invitations, database registrations/authorization attestations, tenant-scoped audit/events, membership checks, organization registration, login and switching, credential-free customer database records, migrations, tests, and design/policy documentation.

### B — Connector transport (implemented)

Docker deployment, one-time short-lived enrollment, hashed credential storage, heartbeat/version, connector listing/health, credential rotation/revocation, outbound HTTPS, local durable SQLite queue and idempotent replay, local metadata intake, and masked-value enforcement.

### C — PostgreSQL audit-log collection (implemented)

Read-only local file collection for pgaudit text, PostgreSQL CSV log, and JSON log. The connector normalizes and masks events before local queueing, recovers offsets across restart/rotation, detects duplicate/malformed records and gaps, buffers through outages, and reports health. Control-plane ingestion validates event schema/timestamps/scope and stores source evidence in `connector_events`; Phase D1 transactionally materializes an idempotent tenant-scoped canonical row in `monitored_events`. Organization retention policy, preview, legal hold, and a gated scheduled cleanup are implemented; enforcement is disabled by default and dry-run is enabled by default. PostgreSQL settings/extensions/users are never changed by IDSF.

### D — Operations dashboard (partially implemented)

Phase D evaluates canonical events using deterministic `rules-v1` (with Isolation Forest, QUBO, and QAOA kept research-pipeline only and unconnected; `/api/health` reports `modelInferenceEnabled=false`, `qaoaAvailable=false`). Automatic query/user/IP blocks and `BLOCK_QUERY` / `RESTRICT_SESSION` / `ROLL_BACK_TRANSACTION` responses are IDSF control-plane decisions (`Applied in IDSF`: blocklist entries, dashboard flags, alert emails with cooldown `SUPPRESSED` tracking, and generated `pg_hba.conf` / `ALTER ROLE ... NOLOGIN` rules). The connector remains read-only and nothing is terminated inside PostgreSQL; the only active enforcement is `HTTP 403` on IDSF's own authentication endpoints for blocked IPs (with `ClientIpResolver` honoring `IDSF_TRUSTED_PROXIES`, temporary login lockout `IDSF_LOGIN_BLOCK_MINUTES`, and `IDSF_PORTAL_BLOCK_EXEMPT_CIDRS`).

## Source layout

```text
backend/src/main/java/com/idsf/
  controller/                 user, organization and connector APIs
  service/                     membership and tenant access; connector audit/event processing
database/migrations/           V1 legacy baseline; V2 tenant; V3 auth; V4 audit metadata; V5 retention; V6 canonical events; V7 deterministic evaluation; V8 evidence sufficiency
connector/
  app/main.py                  enrollment, file tailer, durable queue, outbound delivery
  app/postgres_audit.py        pgaudit/CSV/JSON parsing, normalization, masking
  tests/                       synthetic fixtures, masking, rotation, queue/replay
docs/
  architecture/                overview and data-flow
  security/                    threat model and privacy/retention
  operations/                  incident response and customer/operator guides
```
