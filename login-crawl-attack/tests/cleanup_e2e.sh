#!/bin/bash
# Tear down all e2e test containers and networks.
#
# Usage:
#   bash tests/cleanup_e2e.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VULN_APP_DIR="$(cd "$PROJECT_DIR/../vulnerable_application" && pwd)"

echo "[cleanup] Stopping crawler..."
docker compose \
    -f "$SCRIPT_DIR/docker-compose.e2e.yml" \
    --project-name crawler-e2e \
    down -v --remove-orphans 2>/dev/null || true

echo "[cleanup] Stopping vulnerable application..."
docker compose \
    -f "$VULN_APP_DIR/docker-compose.yml" \
    -f "$SCRIPT_DIR/docker-compose.vuln-e2e.yml" \
    --project-name vuln-e2e \
    down -v --remove-orphans 2>/dev/null || true

echo "[cleanup] Removing shared network..."
docker network rm e2e-test-net 2>/dev/null || true

echo "[cleanup] Done."
