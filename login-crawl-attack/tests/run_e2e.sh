#!/bin/bash
# End-to-end test: run the JWT crawler/attack tool against the vulnerable application.
#
# Usage (from login-crawl-attack/):
#   bash tests/run_e2e.sh
#
# What it does:
#   1. Starts the vulnerable JWT application (7 endpoints + nginx)
#   2. Runs a single crawler worker against it
#   3. Validates that all expected vulnerabilities were found
#   4. Cleans up all containers and networks
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VULN_APP_DIR="$(cd "$PROJECT_DIR/../vulnerable_application" && pwd)"

# Colours for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; }

# ---------------------------------------------------------------------------
# Step 0: Clean previous test data
# ---------------------------------------------------------------------------
info "Cleaning previous test data..."
# Files created inside Docker are owned by root; use a container to clean them
docker run --rm -v "$SCRIPT_DIR/data_e2e:/data" -v "$SCRIPT_DIR/logs_e2e:/logs" \
    -v "$SCRIPT_DIR/saved_state_e2e:/state" -v "$SCRIPT_DIR/jwt_tool_config_test:/jwt" \
    alpine sh -c "rm -rf /data/* /data/.* /logs/* /state/* /jwt/* 2>/dev/null; true" 2>/dev/null || true
rm -rf "$SCRIPT_DIR/data_e2e" "$SCRIPT_DIR/logs_e2e" "$SCRIPT_DIR/saved_state_e2e" "$SCRIPT_DIR/jwt_tool_config_test" 2>/dev/null || true
mkdir -p "$SCRIPT_DIR/data_e2e" "$SCRIPT_DIR/logs_e2e" "$SCRIPT_DIR/saved_state_e2e"

# ---------------------------------------------------------------------------
# Step 1: Generate test jwt_tool config with patched JWKS URLs
# ---------------------------------------------------------------------------
info "Generating test jwt_tool config..."
mkdir -p "$SCRIPT_DIR/jwt_tool_config_test"

# Copy all existing config files (keys, jwks, ini)
cp "$PROJECT_DIR/jwt_tool_config/"* "$SCRIPT_DIR/jwt_tool_config_test/" 2>/dev/null || true

# Patch jwtconf.ini to point JWKS URLs at the crawler container
if [ -f "$SCRIPT_DIR/jwt_tool_config_test/jwtconf.ini" ]; then
    sed -i 's|^jwksloc = .*|jwksloc = http://jwt-crawler-test:8000/.well-known/jwks.json|' \
        "$SCRIPT_DIR/jwt_tool_config_test/jwtconf.ini"
    sed -i 's|^jwksdynamic = .*|jwksdynamic = http://jwt-crawler-test:8000/.well-known/jwks.json|' \
        "$SCRIPT_DIR/jwt_tool_config_test/jwtconf.ini"
    info "Patched jwtconf.ini JWKS URLs to point at jwt-crawler-test:8000"
else
    warn "jwtconf.ini not found in jwt_tool_config/ -- jku-spoof attacks may not work"
fi

# ---------------------------------------------------------------------------
# Step 2: Create shared Docker network (idempotent)
# ---------------------------------------------------------------------------
info "Creating shared Docker network 'e2e-test-net'..."
docker network create e2e-test-net 2>/dev/null || true

# ---------------------------------------------------------------------------
# Step 3: Start vulnerable application
# ---------------------------------------------------------------------------
info "Starting vulnerable application..."
docker compose \
    -f "$VULN_APP_DIR/docker-compose.yml" \
    -f "$SCRIPT_DIR/docker-compose.vuln-e2e.yml" \
    --project-name vuln-e2e \
    up -d --build

# ---------------------------------------------------------------------------
# Step 4: Wait for vulnerable app to be healthy
# ---------------------------------------------------------------------------
info "Waiting for vulnerable app on http://localhost:5000/ ..."
for i in $(seq 1 60); do
    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5000/ 2>/dev/null || echo "000")
    if [ "$HTTP_CODE" = "200" ]; then
        info "Vulnerable app is ready (HTTP $HTTP_CODE)."
        break
    fi
    if [ "$i" -eq 60 ]; then
        error "Vulnerable app did not become ready within 120 seconds."
        error "Last HTTP code: $HTTP_CODE"
        error "Container logs:"
        docker compose \
            -f "$VULN_APP_DIR/docker-compose.yml" \
            -f "$SCRIPT_DIR/docker-compose.vuln-e2e.yml" \
            --project-name vuln-e2e \
            logs --tail=30
        bash "$SCRIPT_DIR/cleanup_e2e.sh"
        exit 1
    fi
    sleep 2
done

# ---------------------------------------------------------------------------
# Step 5: Start crawler (foreground -- blocks until done)
# ---------------------------------------------------------------------------
info "Starting crawler against vuln-nginx:5000 ..."
info "VNC available at localhost:6910 (password: none)"
info "JWKS server available at localhost:8010"

# Run in foreground; capture exit code but don't fail the script on non-zero
# (the crawler may exit non-zero for various reasons; we validate results separately)
set +e
docker compose \
    -f "$SCRIPT_DIR/docker-compose.e2e.yml" \
    --project-name crawler-e2e \
    up --build jwt-crawler-test 2>&1
CRAWLER_EXIT=$?
set -e

if [ "$CRAWLER_EXIT" -ne 0 ]; then
    warn "Crawler exited with code $CRAWLER_EXIT (may be normal for single-host mode)"
fi

# ---------------------------------------------------------------------------
# Step 6: Validate results
# ---------------------------------------------------------------------------
info "Running result validation..."
set +e
python3 "$SCRIPT_DIR/validate_results.py" "$SCRIPT_DIR/data_e2e"
VALIDATION_EXIT=$?
set -e

if [ "$VALIDATION_EXIT" -eq 0 ]; then
    info "All validations PASSED."
else
    error "Some validations FAILED (exit code $VALIDATION_EXIT)."
fi

# ---------------------------------------------------------------------------
# Step 7: Cleanup
# ---------------------------------------------------------------------------
info "Cleaning up..."
bash "$SCRIPT_DIR/cleanup_e2e.sh"

exit $VALIDATION_EXIT
