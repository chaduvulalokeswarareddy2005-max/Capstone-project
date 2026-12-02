# Privacy and retention

## Collection policy

IDSF stores identity and operational metadata needed to administer a tenant: usernames, BCrypt password hashes, memberships, invitations, authorization attestations/references, database labels, connector IDs/version/health, tenant audit activity, and normalized event metadata. Customer database credentials and private keys are never accepted or stored centrally. The connector reads an explicitly configured PostgreSQL log file from a read-only customer-side mount; it does not connect to the database.

The registered database is PostgreSQL-only. The connector reads approved local log files without opening a PostgreSQL connection.

## Minimization and masking

- The event contract carries timestamp, actor/database/object/operation metadata, and normalized query shape, not submitted query text.
- Sensitive values must be represented exactly as `[REDACTED]`.
- Connector event input rejects extra fields (including raw-query-shaped fields), quoted literals, email-like values, and common key/password assignments. Literal values, email-like values, long token-shaped values, UUIDs, and numeric literals are masked locally before events enter the durable outbound queue.
- A customer may configure additional identifier names with `IDSF_SENSITIVE_IDENTIFIERS` (comma-separated exact terms such as `email,ssn,phone`); these are replaced in normalized query evidence before queueing.
- Connector bearer credentials are stored only as SHA-256 hashes centrally. The customer-side SQLite file stores the credential for restart/reconnect and must be protected by host access controls and encrypted customer storage.
- Do not place authorization references, event metadata, or tokens in application logs. Logs intentionally use error class/status rather than request bodies or secrets.

## Retention baseline and deletion

Organizations default to 365 days; owners/admins may set a tenant-specific period from 30–365 days. Preview counts cover monitored events and their detection/risk/response records, connector events, tenant audit records, and tenant-scoped legacy audit records. Event child rows are removed by their event foreign-key cascade. Every policy update records old/new days, acting user, and timestamp in the tenant audit trail.

The scheduled cleanup runs only when `IDSF_RETENTION_ENFORCEMENT_ENABLED=true`. `IDSF_RETENTION_DRY_RUN=true` is the default and prevents deletion even if enforcement is enabled. Set dry-run false only after reviewing the organization preview and approving production retention operations. Cleanup is performed in tenant scope using that organization's configured cutoff; organizations on legal hold are skipped. The preview endpoint never deletes data, and changing a policy does not trigger an immediate cleanup. Connector-local queue rows are deleted only after platform acknowledgement.

Before production enforcement, verify backup expiry, deletion verification, operational alerts, and customer/legal approval for each tenant policy. Existing records are not deleted by the migration or by a policy update.

## Future raw-query opt-in

Raw query collection is not implemented. If introduced later, it must be disabled by default, separately approved by an organization owner, normalized/masked before leaving the customer network, strictly retention-bounded, and excluded from ordinary application logs. Do not collect raw query values as a fallback when masking fails.
