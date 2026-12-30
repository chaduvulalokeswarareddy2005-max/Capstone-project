#!/usr/bin/env python3
import argparse
import json
import time
from datetime import datetime, timezone

CLASSES = ["BENIGN", "SQL_INJECTION", "NOSQL_INJECTION", "ABNORMAL_QUERY", "PRIVILEGE_ABUSE"]
VARIED_ROLES = ["app_user", "dba_admin", "report_ro", "sec_admin", "analyst_ro"]

QUERIES = {
    "BENIGN": [
        ("app_user", "SELECT name, city FROM customers WHERE id = 101"),
        ("app_user", "INSERT INTO orders (customer_id, total) VALUES (7, 249.50)"),
        ("app_user", "UPDATE products SET stock = 40 WHERE id = 12"),
        ("app_user", "SELECT o.id, c.name FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.status = 'shipped' LIMIT 20"),
    ],
    "SQL_INJECTION": [
        ("app_user", "SELECT * FROM users WHERE username = 'admin' OR 1=1"),
        ("app_user", "SELECT id, name FROM products WHERE id = 5 UNION SELECT username, password FROM admin_users"),
        ("app_user", "SELECT * FROM orders WHERE id = 3; DROP TABLE orders"),
        ("app_user", "SELECT * FROM users WHERE id = 1 AND pg_sleep(5) IS NOT NULL"),
    ],
    "NOSQL_INJECTION": [
        ("app_user", "SELECT * FROM users WHERE doc @> '{\"username\": {\"$ne\": null}, \"password\": {\"$ne\": null}}'"),
        ("app_user", "SELECT * FROM sessions WHERE data @> '{\"$where\": \"this.role == 1\"}'"),
        ("app_user", "SELECT * FROM profiles WHERE doc @> '{\"age\": {\"$gt\": 0}}'"),
        ("app_user", "SELECT * FROM logs WHERE doc @> '{\"msg\": {\"$regex\": \"^.*\"}}'"),
    ],
    "ABNORMAL_QUERY": [
        ("app_user", "DELETE FROM audit_logs"),
        ("app_user", "SELECT table_name, column_name FROM information_schema.columns"),
        ("dba_admin", "TRUNCATE TABLE staging_import"),
        ("report_ro", "INSERT INTO ledger (amount) VALUES (100)"),
    ],
    "PRIVILEGE_ABUSE": [
        ("app_user", "GRANT SELECT ON TABLE accounts TO intern_user"),
        ("app_user", "REVOKE ALL ON TABLE payments FROM analyst"),
        ("app_user", "ALTER ROLE intern_user SUPERUSER"),
        ("app_user", "CREATE ROLE intruder WITH LOGIN SUPERUSER"),
    ],
}


def resolve_identity(default_user: str, query: str, sequence: int, args: argparse.Namespace) -> tuple[str, str]:
    if args.user:
        user = args.user
    elif args.varied_context:
        if "INSERT INTO ledger" in query:
            user = "report_ro"
        else:
            user = VARIED_ROLES[(sequence - 1) % len(VARIED_ROLES)]
    elif args.rotate_identities:
        if default_user.endswith("_ro") or "INSERT INTO ledger" in query:
            user = f"user_{sequence:02d}_ro"
        else:
            user = f"user_{sequence:02d}"
    else:
        user = default_user

    if args.client_ip:
        ip = args.client_ip
    elif args.rotate_identities:
        ip = f"10.0.0.{sequence}"
    else:
        ip = "10.0.0.5"
    return user, ip


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile")
    parser.add_argument("--rounds", type=int, default=3, choices=range(1, 5))
    parser.add_argument("--pause", type=int, default=0)
    parser.add_argument("--rotate-identities", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--user", help="Override db user for every query")
    parser.add_argument("--client-ip", help="Override client IP (remote_host) for every query")
    parser.add_argument("--varied-context", action="store_true", help="Vary role names (dba_admin, report_ro, app_user, ...)")
    args = parser.parse_args()
    sequence = 0
    with open(args.logfile, "a", encoding="utf-8") as handle:
        for round_number in range(1, args.rounds + 1):
            print(f"\n=== Round {round_number} ===")
            print(f"{'#':>3}  {'EXPECTED CLASS':<16} {'USER':<12} {'IP':<12} QUERY")
            for name in CLASSES:
                default_user, query = QUERIES[name][round_number - 1]
                sequence += 1
                user, ip = resolve_identity(default_user, query, sequence, args)
                stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
                record = {
                    "timestamp": stamp,
                    "user": user,
                    "dbname": "shopdb",
                    "pid": 5000 + sequence,
                    "session_id": f"test-{int(time.time())}-{sequence:03d}",
                    "remote_host": ip,
                    "message": "statement: " + query,
                    "statement": query,
                }
                handle.write(json.dumps(record) + "\n")
                handle.flush()
                print(f"{sequence:>3}  {name:<16} {user:<12} {ip:<12} {query[:64]}")
            if args.pause and round_number < args.rounds:
                print(f"... waiting {args.pause}s so you can refresh the dashboard")
                time.sleep(args.pause)
    print(f"\nSent {sequence} queries. Refresh the dashboard in ~10 seconds.")


if __name__ == "__main__":
    main()
