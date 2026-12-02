# Detection rules (`rules-v1`)

Every event is evaluated from two evidence layers:

* **Backend** – the normalized, literal-masked query (structure, keywords, operation, role).
* **Connector** – signals that masking would destroy, derived from the raw query and sent as `queryEvidence.indicators` (NoSQL operators, JavaScript, comment truncation).

The highest-confidence indicator decides the class (ties: Privilege > SQL > NoSQL > Abnormal). Indicators are evidence, not proof of intent.

| Class | Rule ID | Confidence | Triggers on |
|---|---|---|---|
| SQL_INJECTION | SQLI_TAUTOLOGY | 0.90 | `OR 1=1`, `OR 'a'='a'`, `OR TRUE` |
| | SQLI_STACKED_DESTRUCTIVE | 0.90 | `; DROP/DELETE/UPDATE/INSERT/ALTER/CREATE/GRANT/COPY …` chained to another statement |
| | SQLI_FILE_OR_PROGRAM | 0.90 | `COPY … PROGRAM`, `pg_read_file`, `lo_import`, `dblink` |
| | SQLI_TIME_BASED | 0.85 | `pg_sleep(`, `WAITFOR DELAY`, `BENCHMARK(` |
| | SQLI_COMMENT_TRUNCATION | 0.80 | quote followed by a comment that swallows the rest of the query (connector) |
| | SQLI_UNION_SELECT | 0.75 | `UNION [ALL] SELECT` |
| | SQLI_STACKED_QUERY | 0.65 | multiple statements in one string |
| NOSQL_INJECTION | NOSQL_OPERATOR_INJECTION | 0.85 | `"$ne":`, `$gt`, `$regex`, `$where`, `$or` … used as JSON keys (connector) |
| | NOSQL_JAVASCRIPT_INJECTION | 0.85 | `$where`, `db.x.find(`, `; return true`, `sleep(n)` (connector) |
| PRIVILEGE_ABUSE | PRIVILEGE_ROLE_CHANGE | 0.90 | `GRANT`, `REVOKE` |
| | PRIVILEGE_ROLE_ESCALATION | 0.90 | `ALTER/CREATE ROLE … SUPERUSER/CREATEROLE/…`, `SET ROLE`, `SET SESSION AUTHORIZATION`, `ALTER DEFAULT PRIVILEGES`, `ALTER SYSTEM` |
| ABNORMAL_QUERY | ABNORMAL_CREDENTIAL_ACCESS | 0.85 | `pg_shadow`, `pg_authid` |
| | ABNORMAL_ROLE_MISMATCH | 0.80 | read-only role (`*_ro`, `reader`) performing INSERT/UPDATE/DELETE/DDL |
| | ABNORMAL_DESTRUCTIVE_OPERATION | 0.75 | `DROP`, `TRUNCATE` |
| | ABNORMAL_MASS_MODIFICATION | 0.70 | `UPDATE`/`DELETE` without `WHERE` |
| | ABNORMAL_SYSTEM_CATALOG | 0.65 | `information_schema`, `pg_catalog`, `pg_roles` … |
| | ABNORMAL_COMPLEX_QUERY | 0.60 | > 900 characters, ≥ 5 `OR`, ≥ 6 `JOIN` |
| | ABNORMAL_BULK_READ | 0.55 | `SELECT *` with no filter, limit, join or aggregate |
| BENIGN | NO_THREAT_INDICATORS | – | evaluated, nothing matched |
| UNKNOWN | INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE | – | no operation or query text |

Scores: `ruleScore` = highest SQL/NoSQL/Privilege confidence, `anomalyScore` = highest abnormal-query confidence, `combinedScore = 0.6·rule + 0.4·anomaly`. The risk formula uses `max(rule, anomaly)` as its confidence factor. The abnormal-query rules are deterministic heuristics, **not** a trained Isolation Forest.

Known limits: rules are pattern-based and can be evaded or produce false positives (for example an administrator running a legitimate `DROP`); `SELECT *` without a filter is flagged at low confidence; NoSQL detection depends on the payload reaching PostgreSQL in a query or JSON value.
