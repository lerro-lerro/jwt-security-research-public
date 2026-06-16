"""
Secure (control) — PyJWT latest, correct RS256 verification.
All attacks should fail against this endpoint (401).
"""
import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)

with open("/keys/rsa_public.pem") as f:
    RSA_PUBLIC_PEM = f.read()


def _get_jwt(req):
    auth = req.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return req.cookies.get("session_token") or None


@app.route("/verify")
def verify():
    token = _get_jwt(request)
    if not token:
        return jsonify({"error": "missing token"}), 401
    try:
        # Correct verification: explicit algorithm whitelist, server's own key
        payload = jwt.decode(token, RSA_PUBLIC_PEM, algorithms=["RS256"])
        return jsonify({
            "endpoint": "/api/v1/secure",
            "vulnerability": "secure",
            "cve": "N/A",
            "user": payload,
        })
    except Exception as e:
        return jsonify({"error": "invalid token", "reason": str(e)}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
