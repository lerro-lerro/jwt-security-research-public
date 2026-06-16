#!/usr/bin/env python3
"""
run_temp_jwks_server.py

JWKS (JSON Web Key Set) server.
Serves public keys from jwt_tool config for JWT verification during testing.
Used by jwt_tool to spoof JWKS attacks (-X s).
"""

import os
import json
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

# Container environment paths and ports
JWKS_PORT = int(os.environ.get("JWKS_PORT", 8000))
JWKS_HOST = os.environ.get("JWKS_HOST", "0.0.0.0")
JWKS_FILE = Path("/root/.jwt_tool/jwttool_custom_jwks.json")


class JWKSHandler(BaseHTTPRequestHandler):
    """HTTP handler for JWKS endpoint."""
    
    jwks_data = {"keys": []}
    
    def do_GET(self):
        """Handle GET request for JWKS."""
        if self.path in ("/.well-known/jwks.json", "/jwttool_custom_jwks.json"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps(self.jwks_data).encode())
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")
    
    def do_OPTIONS(self):
        """Handle CORS preflight requests."""
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
    
    def log_message(self, format, *args):
        """Suppress default logging."""
        pass


def load_jwks():
    """Load JWKS from jwt_tool config directory."""
    if JWKS_FILE.exists():
        try:
            with open(JWKS_FILE, "r") as f:
                jwks = json.load(f)
            print(f"[✓] Loaded JWKS from {JWKS_FILE}")
            return jwks
        except Exception as e:
            print(f"[!] Error loading JWKS file: {e}")
    else:
        print(f"[WARN] JWKS file not found at {JWKS_FILE}")
    
    return {"keys": []}


def run_server():
    """Start the JWKS server."""
    # Load JWKS data
    JWKSHandler.jwks_data = load_jwks()
    
    # Create server (listen on all interfaces inside container)
    server_address = (JWKS_HOST, JWKS_PORT)
    httpd = HTTPServer(server_address, JWKSHandler)
    
    print(f"[✓] JWKS Server started on {JWKS_HOST}:{JWKS_PORT}")
    print(f"[ℹ] JWKS endpoint: http://localhost:{JWKS_PORT}/.well-known/jwks.json")
    print(f"[ℹ] Container JWKS URL: http://jwt-crawler:{JWKS_PORT}/.well-known/jwks.json")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[✓] JWKS server shutting down")
        httpd.shutdown()


if __name__ == "__main__":
    run_server()
