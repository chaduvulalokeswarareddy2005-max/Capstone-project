#!/usr/bin/env bash
# Starts the connector for the jsonlog sample file and sends sample queries.
# Usage:  bash scripts/start-connector-mac.sh <ENROLLMENT_TOKEN>
set -euo pipefail
TOKEN="${1:-}"
[ -n "$TOKEN" ] || { echo "Usage: bash scripts/start-connector-mac.sh <ENROLLMENT_TOKEN>"; echo "Get the token in the dashboard: Databases -> Enrollment token."; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/connector"

mkdir -p postgres-logs && touch postgres-logs/postgresql.json
cat > .env <<ENV
IDSF_PLATFORM_URL=http://host.docker.internal:8080
IDSF_ENROLLMENT_TOKEN=$TOKEN
IDSF_LOCAL_INGEST_TOKEN=$(openssl rand -hex 24)
IDSF_CONNECTOR_PORT=8081
IDSF_POSTGRES_LOG_DIRECTORY=./postgres-logs
IDSF_POSTGRES_LOG_PATH=/var/log/postgres/postgresql.json
IDSF_POSTGRES_LOG_FORMAT=jsonlog
IDSF_LOG_POLL_SECONDS=2
IDSF_SENSITIVE_IDENTIFIERS=email,ssn,phone
ENV

docker compose --env-file .env up --build -d
echo "Waiting for the connector..."
for _ in $(seq 1 40); do
  curl -fs http://127.0.0.1:8081/health >/dev/null 2>&1 && break
  sleep 2
done
curl -s http://127.0.0.1:8081/health; echo

python3 "$ROOT/scripts/generate_sample_queries.py" postgres-logs/postgresql.json
echo "Done. Wait ~15 seconds, then refresh http://localhost:5173 (Overview / Events / Alerts)."
