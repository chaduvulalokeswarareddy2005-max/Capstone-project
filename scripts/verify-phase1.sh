#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "== backend tests =="
(cd "$ROOT/backend" && mvn -q test)

echo "== ml-service tests =="
(cd "$ROOT/ml-service" && python3 -m pytest)

echo "== frontend tests =="
(cd "$ROOT/frontend" && npm test)

echo "Phase 1 unit tests passed."
