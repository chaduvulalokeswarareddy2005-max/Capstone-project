#!/usr/bin/env python3
"""Interactive terminal helper to manually type and inject PostgreSQL log queries."""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_LOGFILE = Path(__file__).resolve().parent.parent / "connector" / "postgres-logs" / "postgresql.json"


def append_query(logfile: Path, user: str, query: str, dbname: str, remote_host: str, seq: int) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    record = {
        "timestamp": stamp,
        "user": user,
        "dbname": dbname,
        "pid": 9000 + seq,
        "session_id": f"manual-{int(time.time())}-{seq:03d}",
        "remote_host": remote_host,
        "message": "statement: " + query,
        "statement": query,
    }
    logfile.parent.mkdir(parents=True, exist_ok=True)
    with logfile.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
        handle.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Manually type and inject queries into IDSF connector logs.")
    parser.add_argument("--logfile", default=str(DEFAULT_LOGFILE), help="Path to postgresql.json log file")
    parser.add_argument("--user", help="Database user (default: prompted interactively)")
    parser.add_argument("--dbname", default="shopdb", help="Database name (default: shopdb)")
    parser.add_argument("--ip", default="10.0.0.5", help="Client IP address (default: 10.0.0.5)")
    parser.add_argument("--query", help="Single query to inject non-interactively")
    args = parser.parse_args()

    logfile = Path(args.logfile)

    if args.query:
        user = (args.user or "app_user").strip()
        append_query(logfile, user, args.query.strip(), args.dbname.strip(), args.ip.strip(), 1)
        print(f"Injected as {user} ({args.ip}): {args.query.strip()}")
        print("Check the dashboard and email alerts in ~5 seconds.")
        return

    print("=== IDSF Manual Query Injector ===")
    print(f"Log file: {logfile}")
    print("Type a SQL/NoSQL query and press Enter to inject it. Type 'exit' or 'quit' to stop.\n")

    default_user = args.user.strip() if args.user else (input("DB user [app_user]: ").strip() or "app_user")
    default_ip = input(f"Client IP [{args.ip}]: ").strip() or args.ip
    seq = 0

    try:
        while True:
            query = input(f"\n[{default_user}@{default_ip}] Query> ").strip()
            if not query:
                continue
            if query.lower() in {"exit", "quit", "q"}:
                print("Done.")
                break
            seq += 1
            append_query(logfile, default_user, query, args.dbname, default_ip, seq)
            print(f"Injected #{seq} -> connector will forward in ~2-5s (check dashboard / email).")
    except (EOFError, KeyboardInterrupt):
        print("\nDone.")
        sys.exit(0)


if __name__ == "__main__":
    main()
