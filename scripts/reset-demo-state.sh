#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v docker >/dev/null 2>&1 && [[ -d "$HOME/Applications/Docker.app/Contents/Resources/bin" ]]; then
  export PATH="$HOME/Applications/Docker.app/Contents/Resources/bin:$PATH"
fi

YES=false
for arg in "$@"; do
  if [[ "$arg" == "--yes" || "$arg" == "-y" ]]; then
    YES=true
  fi
done

if [[ "$YES" != "true" ]]; then
  read -r -p "Deactivate all active blocklist rules and clear auth_rate_limit_buckets? [y/N] " reply
  case "$reply" in
    [yY][eE][sS]|[yY]) ;;
    *)
      echo "Aborted."
      exit 1
      ;;
  esac
fi

cd "$ROOT_DIR"
docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
UPDATE blocked_entities
SET active = FALSE,
    unblocked_at = now(),
    unblocked_by = 'reset-demo-state'
WHERE active = TRUE;

DELETE FROM auth_rate_limit_buckets;
SQL

echo "Demo state reset: all active blocks deactivated and auth_rate_limit_buckets cleared."
