# Customer administrator: authorize and configure PostgreSQL monitoring

## Authorization and workspace

1. Create an IDSF organization using the dashboard's **Register an organization** flow. The first account is the `OWNER`.
2. Obtain written authorization from the database owner/security authority for the monitoring purpose, log sources, and event metadata before connecting any real source.
3. Register a descriptive PostgreSQL database name, affirm authorization, and enter a reference to the written approval (for example, an internal change/control ticket ID). Never include a password, connection URI, private key, or customer data in this reference.
4. Registration is PostgreSQL-only and starts in `PENDING_SETUP`.
5. Invite an existing IDSF username using the organization workflow. Invitations are role-scoped and expire after 24 hours.

## Customer-controlled PostgreSQL audit configuration

IDSF does not install `pgaudit`, modify PostgreSQL settings, reload or restart PostgreSQL, create database users, or execute database queries. A customer DBA must review and approve any source-side changes and perform them through the customer's normal change process. No database password or connection string is needed by the IDSF Connector.

The connector accepts audit lines in these local file formats:

- **pgaudit text**: PostgreSQL text log prefix must include timestamp and `user@database`; the record must contain a supported `AUDIT: SESSION` or `AUDIT: OBJECT` payload.
- **PostgreSQL CSV log**: standard `csvlog` records with an audit message or statement.
- **PostgreSQL JSON log**: one JSON log object per line with timestamp, user, database, and audit message or statement fields.

For pgaudit, the DBA may choose and approve an audit policy such as read/write/DDL/role events. Installing the extension and setting `shared_preload_libraries`, `pgaudit.log`, `log_line_prefix`, logging destination, collector, retention, and restart/reload requirements remain entirely customer-operated. For built-in CSV or JSON logging, the DBA must decide which statements are logged and whether the customer log policy permits query text in local logs.

Raw logs may contain sensitive values and must stay in the customer's protected network/storage. The connector opens the configured file read-only, masks values locally, and sends only normalized metadata. A log parse failure does not fall back to raw forwarding.

## Organization retention

Organization owners/admins configure retention under **Organization Settings → Data Retention**. New organizations default to 365 days; allowed values are 30–365 days. The preview page reports record counts without deleting. Legal hold pauses cleanup for the whole organization.

Scheduled deletion remains disabled unless an operator explicitly enables `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`; dry-run mode is enabled by default and must be explicitly disabled before any scheduled deletion. Policy updates do not trigger immediate deletion. See [privacy and retention](../security/privacy-retention.md) for the complete deletion scope and safeguards.

## Safety and connector enrollment

- Use customer-managed access control for log files and connector state. No database credentials are required by the connector.
- Enforcement remains disabled; recommendations never block, restrict, roll back, or alter database activity.
- After registration, an owner/admin requests a one-use, 15-minute enrollment token at `POST /api/organizations/{orgId}/databases/{databaseId}/enrollment`. Deliver it to the connector operator through an approved secret channel.
- Verify the connector appears under the expected organization/database and review its reported monitoring status and last log event.
- Revoke an unwanted connector immediately. Re-enrollment requires a fresh token.
