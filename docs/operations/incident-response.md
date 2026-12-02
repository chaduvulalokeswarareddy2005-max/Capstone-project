# Incident response

This is the initial operating procedure; production operators must adapt it to their on-call, legal, privacy, and customer-notification requirements before launch.

## Connector credential compromise

1. Identify the affected organization, database, and connector from the connector registry.
2. Revoke via `POST /api/organizations/{orgId}/connectors/{connectorId}/revoke` or the authenticated owner/admin dashboard/API client.
3. Confirm connector status is `REVOKED`; the revoked bearer credential must fail heartbeat and event ingestion.
4. Coordinate with the customer connector operator to remove the connector's local state volume, issue a new enrollment token, and re-enroll only after authorization is reconfirmed.
5. Preserve tenant audit records and relevant platform/edge logs without copying bearer tokens or raw event values into the incident ticket.
6. Assess data exposure and notification obligations with the customer privacy/security owner.

## Suspected cross-tenant access

1. Disable the affected user/account or API route and preserve immutable infrastructure logs.
2. Identify tenant IDs, resource IDs, and request identifiers; do not include event payload secrets in tickets.
3. Review organization membership, authorization checks, tenant audit, and database query filters.
4. Add a regression test for the exact tenant boundary before restoring access.
5. Notify affected customer security contacts according to contract and legal policy.

## Connector outage or queue growth

1. Check connector `/health` for queued count and last outbound error; do not request the credential from the operator.
2. Check platform TLS/availability and connector version/last heartbeat.
3. Restore connectivity; allow the connector to replay queued UUIDs. The API deduplicates successful replays.
4. If authentication is rejected, revoke/rotate or re-enroll using the customer operator procedure.
5. Do not delete the local SQLite volume until events are delivered or the customer explicitly authorizes discard.

## Platform secret exposure

Rotate JWT and database secrets through the managed secret store, restart affected services, invalidate sessions where possible, and audit deployments. Do not place secret values in incident logs, terminal transcripts, source control, or this repository.
