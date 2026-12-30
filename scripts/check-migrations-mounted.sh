#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIGRATIONS_DIR="${ROOT_DIR}/database/migrations"
COMPOSE_FILE="${ROOT_DIR}/infra/docker-compose.yml"

missing=0
for file in "${MIGRATIONS_DIR}"/V*.sql; do
  base="$(basename "$file")"
  if ! grep -Fq "database/migrations/${base}:/docker-entrypoint-initdb.d/" "${COMPOSE_FILE}"; then
    echo "ERROR: Migration ${base} is not mounted in infra/docker-compose.yml" >&2
    missing=1
  fi
done

if [[ "$missing" -ne 0 ]]; then
  exit 1
fi

echo "All database migrations in database/migrations are mounted in infra/docker-compose.yml."
