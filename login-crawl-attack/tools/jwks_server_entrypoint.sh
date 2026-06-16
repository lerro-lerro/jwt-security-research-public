#!/bin/bash
set -e

JWKS_PORT=${JWKS_PORT:-8000}
TUNNEL_URL_FILE="/app/shared/tunnel_url"
READY_FILE="/app/shared/jwks_ready"

# Clean up from previous runs
rm -f "$TUNNEL_URL_FILE" "$READY_FILE"
mkdir -p /app/shared

echo "[JWKS-SERVER] Starting JWKS HTTP server on port $JWKS_PORT..."
python3 -B /app/tools/run_temp_jwks_server.py &
JWKS_PID=$!
sleep 2

# Verify JWKS server is responding
for i in $(seq 1 10); do
    if curl -sf "http://localhost:$JWKS_PORT/jwttool_custom_jwks.json" > /dev/null 2>&1; then
        echo "[JWKS-SERVER] JWKS HTTP server is up"
        break
    fi
    if [ "$i" -eq 10 ]; then
        echo "[JWKS-SERVER] ERROR: JWKS server not responding after 10 attempts"
        exit 1
    fi
    sleep 1
done

echo "[JWKS-SERVER] Starting cloudflared tunnel..."
# cloudflared logs the tunnel URL to stderr in a format like:
#   INF |  https://random-words.trycloudflare.com   |
# We pipe combined output and watch for the URL pattern.
cloudflared tunnel --url "http://localhost:$JWKS_PORT" 2>&1 | while IFS= read -r line; do
    echo "[CLOUDFLARED] $line"
    if echo "$line" | grep -qP 'https://[a-zA-Z0-9-]+\.trycloudflare\.com'; then
        TUNNEL_URL=$(echo "$line" | grep -oP 'https://[a-zA-Z0-9-]+\.trycloudflare\.com')
        echo "[JWKS-SERVER] Tunnel URL detected: $TUNNEL_URL"
        echo "$TUNNEL_URL" > "$TUNNEL_URL_FILE"
        touch "$READY_FILE"
    fi
done &
CLOUDFLARED_PID=$!

# Wait for tunnel URL to be available (timeout 90s)
echo "[JWKS-SERVER] Waiting for cloudflared tunnel URL..."
for i in $(seq 1 90); do
    if [ -f "$READY_FILE" ]; then
        echo "[JWKS-SERVER] Tunnel ready: $(cat "$TUNNEL_URL_FILE")"
        echo "[JWKS-SERVER] JWKS available at: $(cat "$TUNNEL_URL_FILE")/jwttool_custom_jwks.json"
        break
    fi
    sleep 1
done

if [ ! -f "$READY_FILE" ]; then
    echo "[JWKS-SERVER] ERROR: Cloudflared tunnel did not start within 90 seconds"
    exit 1
fi

# Keep running - wait for the JWKS server process
wait $JWKS_PID
