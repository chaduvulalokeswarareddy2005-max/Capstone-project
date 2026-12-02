# IDSF – Code review and fixes

## Fixed in this version

| # | Severity | Problem | Fix |
|---|----------|---------|-----|
| 1 | Critical | Connector sent `queryEvidence` in snake_case (`tautology_pattern`…); the backend expects camelCase and rejects unknown JSON properties, so batches containing evidence were rejected with HTTP 400 and retried forever. | Connector now sends camelCase; backend also accepts the snake_case names (`@JsonAlias`); connector test updated. |
| 2 | High | Parameterized queries (`$1`, `$2`, the normal form in PostgreSQL logs) were treated as raw literals by both validators and silently dropped. | `$` and `-` added to the look-behind in both regexes. |
| 3 | High | Actor or database names with a hyphen and a number (`app-1`, `pg-16`) were rejected as "raw numbers". | Same regex fix. |
| 4 | High | `GRANT/REVOKE ... ON TABLE` is reported with object type `TABLE`, but the only detection rule required `ROLE`, so the rule never fired on real log output. | Rule now matches any GRANT/REVOKE whose metadata starts with GRANT/REVOKE. Docs updated. |
| 5 | Medium | `multiple_statements` counted `;` inside string literals; `destructive_operation` ignored stacked `SELECT 1; DROP TABLE x`. | Literals are stripped before splitting; every statement is checked. Test added. |
| 6 | Medium | Java 25 with Spring Boot 3.4.5 (not supported by that Spring version). | Switched to Java 21 LTS (pom, Dockerfile, docs). |
| 7 | Medium | `/api/events` and `/api/alerts` were unbounded and did N+1 queries. | Capped at the latest 500 events. |
| 8 | Medium | Reloading any page bounced the user to /login (no session-loading state). | `loading` state added to auth. |
| 9 | Low | Login errors always said "Request failed (401)"; server messages were discarded. | Server message used; 429 has a friendly message. |
| 10 | Security | `.env` files with live tokens/passwords, `backups/`, `idsf.db` (user table), `.venv` and `dist` were inside the zip. | Removed from this package. **Rotate any secrets that were in those files.** |
| 11 | Config | `connector/.env` began with a stray `]` and duplicated `IDSF_PLATFORM_URL`; Docker Compose refuses such a file. | File removed; use `.env.example`. |

UI: new design system, Overview dashboard, searchable/filterable Events, redesigned Event detail with score breakdown, Alerts, new Databases & connectors page, Audit search, demo mode, removal of repeated disclaimer text.

## Not verified (could not run here)

Maven/JDK and PostgreSQL were not available, so the Java changes and Docker stack were reviewed statically but **not compiled or run**. Run `mvn test` and `docker compose up` before submitting. Frontend unit tests (vitest) were also not run; the UI was bundled, type-checked and exercised end-to-end in a headless browser in demo mode.

## Five-class detection (added)

All five classes are now assigned from the query: BENIGN, SQL_INJECTION, NOSQL_INJECTION, ABNORMAL_QUERY and PRIVILEGE_ABUSE (see `docs/detection-rules.md` for the 19 rules). New migration `V9__query_threat_indicators.sql` must be applied to existing databases. The detection logic was compiled and run here against 30 sample queries (all classified as expected); the connector indicators were tested in Python. The surrounding Spring/JPA/SQL plumbing could only be syntax-checked, not run, so run `mvn test` and `docker compose up` before submitting.

## Remaining gaps between the project report and this code

* **ML:** no Isolation Forest runs in the pipeline. ABNORMAL_QUERY comes from deterministic heuristics. `ml-service` is a standalone demo on synthetic 6-feature data.
* **Risk scale:** the code uses 0–1 (bands at 0.25/0.50/0.75); the report says 0–100.
* **QUBO/QAOA:** no QUBO or QAOA code is in the repository; the dashboard's priority queue is a simple risk-then-recency ranking.
* **Metrics:** the 3,209-event dataset and the training scripts for the reported 89.6 % are not in the zip. The datasets present are a 108,883-row web-request (WAF) dataset and a 1,600-row NoSQL query dataset.
* **Response:** advisory only, as the report states.
