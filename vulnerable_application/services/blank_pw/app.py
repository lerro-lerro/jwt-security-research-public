"""
CWE-321 — Blank HMAC Password.

Application misconfiguration: the server's HMAC secret is set to an
empty string. When the attacker changes alg to HS256 and signs with
key="", PyJWT's jwt.decode() accepts it because the HMAC matches.

    jwt.decode(token, "", algorithms=["HS256"])
"""
import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)

with open("/keys/rsa_public.pem") as f:
    RSA_PUBLIC_PEM = f.read()

# VULNERABLE: HMAC secret is empty string (misconfiguration)
HMAC_SECRET = ""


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
        header = jwt.get_unverified_header(token)
        alg = header.get("alg", "")

        if alg.upper().startswith("HS"):
            # VULNERABLE: verify HMAC with empty-string secret
            payload = jwt.decode(
                token, HMAC_SECRET, algorithms=["HS256", "HS384", "HS512"]
            )
        else:
            payload = jwt.decode(token, RSA_PUBLIC_PEM, algorithms=["RS256"])

        return jsonify({
            "endpoint": "/api/v1/blank-pw",
            "vulnerability": "blank-pw",
            "cve": "CWE-321",
            "user": payload,
        })
    except Exception as e:
        return jsonify({"error": "invalid token", "reason": str(e)}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
