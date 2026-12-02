#!/usr/bin/env python3
"""Append sample queries for all five IDSF classes to a PostgreSQL jsonlog file.

Usage:  python3 scripts/generate_sample_queries.py connector/postgres-logs/postgresql.json
The connector (IDSF_POSTGRES_LOG_FORMAT=jsonlog) picks the lines up within a few seconds.
"""
import json
import sys
from datetime import datetime, timezone

SAMPLES = [
    # (database user, query)  -> expected class
    ("app_user", "SELECT name FROM users WHERE id = 125"),                                     # BENIGN
    ("app_user", "UPDATE orders SET status = 'shipped' WHERE id = 77"),                        # BENIGN
    ("app_user", "SELECT * FROM users WHERE name = 'x' OR 1=1"),                               # SQL_INJECTION
    ("app_user", "SELECT 1; DROP TABLE users"),                                                # SQL_INJECTION
    ("app_user", "SELECT id FROM users WHERE id = 5 UNION SELECT password FROM admin"),        # SQL_INJECTION
    ("app_user", "SELECT * FROM docs WHERE data @> '{\"user\": {\"$ne\": null}}'"),            # NOSQL_INJECTION
    ("app_user", "SELECT * FROM docs WHERE data @> '{\"$where\": \"this.a == 1\"}'"),          # NOSQL_INJECTION
    ("app_user", "DELETE FROM orders"),                                                        # ABNORMAL_QUERY
    ("dba_admin", "DROP TABLE staging_import"),                                                # ABNORMAL_QUERY
    ("app_user", "SELECT table_name FROM information_schema.tables"),                          # ABNORMAL_QUERY
    ("report_ro", "INSERT INTO audit_notes (body) VALUES ('hello')"),                          # ABNORMAL_QUERY
    ("app_user", "GRANT SELECT ON TABLE accounts TO bob"),                                     # PRIVILEGE_ABUSE
    ("app_user", "ALTER ROLE bob SUPERUSER"),                                                  # PRIVILEGE_ABUSE
]


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    with open(sys.argv[1], "a", encoding="utf-8") as handle:
        for index, (user, query) in enumerate(SAMPLES):
            record = {"timestamp": now, "user": user, "dbname": "shopdb", "pid": 4000 + index,
                      "session_id": f"sess-{index:04d}", "remote_host": "10.0.0.5",
                      "message": "statement: " + query, "statement": query}
            handle.write(json.dumps(record) + "\n")
    print(f"Appended {len(SAMPLES)} sample queries to {sys.argv[1]}")


if __name__ == "__main__":
    main()
