#!/bin/bash
set -m -x
export DISPLAY=:99

# Worker identification (set via WORKER_ID env var, defaults to 0)
WORKER_ID=${WORKER_ID:-0}
echo "[START] Worker ID: ${WORKER_ID}"

# Create logs directory if it doesn't exist
mkdir -p /app/logs

# Verify and install dependencies before doing anything else
echo "[START] Verifying and installing Python dependencies..."
if [ -f /app/scripts/verify_and_install_deps.sh ]; then
  bash /app/scripts/verify_and_install_deps.sh
else
  echo "[WARN] scripts/verify_and_install_deps.sh not found, skipping verification"
fi

# Copy jwt_tool config from read-only source mount to writable tmpfs
# (docker-compose.yml provides a tmpfs at /root/.jwt_tool)
echo "[START] Setting up writable jwt_tool config..."
mkdir -p /root/.jwt_tool
cp -r /root/.jwt_tool_src/* /root/.jwt_tool/ 2>/dev/null || true

# Validate that jwt_tool directory is writable — jwt_tool writes null.txt
# and logs.txt at runtime and will crash without write access
if ! touch /root/.jwt_tool/.write_test 2>/dev/null; then
    echo "[ERROR] /root/.jwt_tool is NOT writable! jwt_tool attacks will fail."
    echo "[ERROR] Ensure docker-compose.yml has tmpfs: /root/.jwt_tool for crawler workers."
else
    rm -f /root/.jwt_tool/.write_test
    echo "[START] /root/.jwt_tool is writable — OK"
fi

echo "[START] Generating JWT keys..."
if [ -f /app/tools/generate_jwt_keys.py ]; then
  python3 -B /app/tools/generate_jwt_keys.py 2>&1
else
  echo "[WARN] tools/generate_jwt_keys.py not found, skipping JWT key generation"
fi

# Wait for the centralized JWKS tunnel URL from the jwks-server container
echo "[START] Waiting for JWKS tunnel URL from jwks-server..."
TUNNEL_URL_FILE="/app/shared/tunnel_url"
READY_FILE="/app/shared/jwks_ready"
TUNNEL_URL=""
for i in $(seq 1 120); do
    if [ -f "$READY_FILE" ]; then
        TUNNEL_URL=$(cat "$TUNNEL_URL_FILE")
        echo "[START] Got JWKS tunnel URL: $TUNNEL_URL"
        break
    fi
    sleep 1
done
if [ -z "$TUNNEL_URL" ]; then
    echo "[WARN] JWKS tunnel not ready after 120s, jwks_spoof attack will use existing URL in config"
fi

# Patch jwtconf.ini with the live tunnel URL
if [ -n "$TUNNEL_URL" ]; then
    JWKS_URL="${TUNNEL_URL}/jwttool_custom_jwks.json"
    sed -i "s|^jwksloc = .*|jwksloc = $JWKS_URL|" /root/.jwt_tool/jwtconf.ini
    sed -i "s|^jwksdynamic = .*|jwksdynamic = $JWKS_URL|" /root/.jwt_tool/jwtconf.ini
    echo "[START] Updated jwtconf.ini with tunnel URL: $JWKS_URL"
fi

# Clean up any stale X server lock files from previous runs
echo "[START] Cleaning up stale X lock files..."
rm -f /tmp/.X99-lock /tmp/.X11-unix/X99 2>/dev/null
pkill -9 Xvfb 2>/dev/null || true
sleep 1

echo "[START] Starting Xvfb on display :99..."
Xvfb :99 -screen 0 1920x1080x24 &
XVFB_PID=$!

echo "[START] Waiting for Xvfb to be ready..."
for i in {1..60}; do
  if xdpyinfo -display :99 >/dev/null 2>&1; then
    echo "[START] Xvfb is ready!"
    break
  fi
  sleep 0.5
done

echo "[START] Starting fluxbox window manager..."
fluxbox &

echo "[START] Starting x11vnc on port 5900..."
/app/scripts/start_vnc.sh &
VNC_PID=$!
sleep 2

echo "[START] Starting JWT crawler application..."
python3 -B main.py "$@"

echo "[START] Application completed, shutting down container..."
exit 0
