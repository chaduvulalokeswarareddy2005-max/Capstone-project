#!/usr/bin/env bash
# Creates .env with fresh secrets (only if missing) and starts PostgreSQL + backend + dashboard.
# Run from anywhere:  bash scripts/start-stack-mac.sh        (add --reset to wipe the database first)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

command -v docker >/dev/null || { echo "Docker not found. Install and open Docker Desktop first."; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker Desktop is not running. Open it and wait until it says 'Engine running'."; exit 1; }
command -v openssl >/dev/null || { echo "openssl not found."; exit 1; }

if [ ! -f .env ]; then
  cat > .env <<ENV
POSTGRES_PORT=5432
POSTGRES_DB=idsf
POSTGRES_USER=idsf
POSTGRES_PASSWORD=$(openssl rand -hex 16)
JWT_SECRET=$(openssl rand -base64 36 | tr -d '\n')
JWT_EXPIRATION_MS=3600000
MFA_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr -d '\n')
IDSF_RETENTION_ENFORCEMENT_ENABLED=false
IDSF_RETENTION_DRY_RUN=true
IDSF_RETENTION_CLEANUP_CRON=0 30 2 * * *
IDSF_CORS_ALLOWED_ORIGINS=http://localhost:5173
BACKEND_PORT=8080
FRONTEND_PORT=5173
VITE_API_BASE_URL=http://localhost:8080
ENV
  echo "Created .env with fresh secrets."
fi

if [ "${1:-}" = "--reset" ]; then
  docker compose -f infra/docker-compose.yml --env-file .env down -v
fi

echo "Building and starting IDSF (first build takes several minutes)..."
docker compose -f infra/docker-compose.yml --env-file .env up --build -d

echo "Waiting for the backend to become healthy..."
for _ in $(seq 1 90); do
  if curl -fs http://localhost:8080/api/health >/dev/null 2>&1; then
    echo; echo "IDSF is running. Open http://localhost:5173"; exit 0
  fi
  printf '.'; sleep 3
done
echo; echo "Backend did not become healthy. Check:  docker compose -f infra/docker-compose.yml logs backend"; exit 1
