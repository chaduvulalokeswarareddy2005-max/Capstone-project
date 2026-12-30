# Threat model

## Assets and trust boundaries

- Customer-controlled PostgreSQL infrastructure, audit data, and customer-side secrets.
- Tenant identity, memberships, authorization evidence, connector registrations/credentials, event metadata, and tenant audit records.
- Connector host volume holding a bearer credential and durable event queue.
- Browser JWT and password hashes.
- Boundary between customer network and platform: connector-initiated outbound TLS only.

## Threats and controls

| Threat | Current controls | Remaining work |
| --- | --- | --- |
| Cross-tenant reads or mutations | Explicit organization membership + role checks; scoped event/audit/database/connector SQL; tenant IDs on rows; denied-access tests | Add PostgreSQL RLS and stronger query-level regression tests before high-assurance production |
| Enrollment-token theft/replay | 256-bit random token, hash-only storage, 15-minute expiry, transactional one-use consumption | Continue protecting token delivery/issuance channels |
| Connector credential theft | Random bearer secret, hash-only central storage, local restrictive file permissions, rotation/revocation, HTTPS verification | Customer host secret manager/volume encryption and automatic rotation policy |
| Unauthorized database monitoring | Written customer authorization confirmation/reference required before database registration and enrollment; no database socket or credential is used | Validate evidence lifecycle/workflow with customer legal/security before production |
| Raw query or secret leakage | Read-only local log mount; strict format parser; literal/email/token/UUID/number masking and optional identifier masking before queueing; strict event schema; no raw values in logs | Validate masking against customer-specific log variants and add a formal privacy/security review before production |
| Network outage/data loss | SQLite write-ahead logging, full sync, bounded batches, retry until ack, stable event IDs, deduplication, persisted offset/anchor and restart recovery | Disk capacity quotas, queue alarm, tested restore/rotation procedures |
| Log rotation or silent collection gaps | File identity/inode, offset, cursor anchor, malformed/duplicate/gap counters, heartbeat health status | Exercise all customer-specific rotation/copytruncate policies before production |
| Over-retention or unsafe deletion | Tenant-specific 30–365 day policy; old/new/user audit; dry-run preview; scheduled deletion disabled by default; legal hold; organization-scoped deletes including dependent event records | Approve enablement per deployment, validate backup expiry and deletion verification, and monitor cleanup reports |
| Credential brute force/account takeover | BCrypt, 14-character minimum, database-backed per-address login/registration/MFA rate limits (`ClientIpResolver` ignores forwarding headers unless `IDSF_TRUSTED_PROXIES` matches), temporary auto-expiring IP blocks (`IDSF_LOGIN_BLOCK_MINUTES`, exempting `IDSF_PORTAL_BLOCK_EXEMPT_CIDRS`) returning `HTTP 403`, TOTP required for organization owners/admins, HttpOnly SameSite=Strict session cookies | MFA recovery, email verification, SSO; remember on Docker Desktop host traffic may arrive from the Docker gateway IP |
| Abuse of public registration/invites | Password hash, rate-limited signup, owner-scoped invitation operations, invite acceptance bound to target username | Verified identity and organization signup policy |
| SQL execution or automatic response | No SQL query execution; control-plane blocks (`Applied in IDSF`) update blocklist entries, dashboard flags, emails, and generated `pg_hba` / `NOLOGIN` rules only; connector is read-only and nothing is terminated inside PostgreSQL; active enforcement is `HTTP 403` on IDSF login endpoints only; Isolation Forest / QUBO / QAOA are research-pipeline only | Continuous safety tests on control-plane response logic |
| Compromised platform/API | Role and tenant boundaries; hashed connector credentials; no customer DB credentials in platform | Harden edge TLS, CSP, secure cookie/token strategy, WAF, monitoring, backups, incident response validation |

## High-risk deployment caveats

This repository is a production foundation, not a fully hardened production service. The included Compose files are local-development examples. Deploy behind a managed HTTPS edge, use a secret manager for JWT and MFA encryption keys, set `IDSF_SESSION_COOKIE_SECURE=true`, configure trusted proxy handling, set restrictive network policies, enable database backups and audit export, and validate customer authorization evidence before handling real data. TOTP recovery and MFA key rotation are not implemented. Rate-limit buckets are shared through the control-plane database; their source-address key is an HMAC and is not logged.

## Testable security invariants

- A user without membership cannot query another tenant using a guessed organization or resource UUID.
- Expired, consumed, invalid, and revoked connector tokens fail authentication.
- Connector identity must match all three registered IDs.
- A replayed event ID never creates a second row.
- Raw literals/unmasked values and unknown raw-query fields are rejected before queueing; configured sensitive identifiers are masked locally.
- Expired, revoked, malformed, future-dated, out-of-scope, and invalid-metadata connector submissions are rejected and tenant-audited where connector identity is authenticated.
- The connector opens no PostgreSQL connection and executes no SQL from a log.
- No request path executes SQL sourced from an event.
