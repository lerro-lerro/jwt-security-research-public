"""
CVE-2020-28637 — Null / Empty Signature.

Application-level vulnerability: when the signature segment is empty,
the code calls jwt.decode() with verify_signature=False, bypassing
all signature checks. This is a common misconfiguration pattern in
real-world applications.

    if parts[2] == "":
        jwt.decode(token, options={"verify_signature": False}, ...)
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
        parts = token.split(".")
        if len(parts) == 3 and parts[2] == "":
            # VULNERABLE: empty signature → skip verification entirely.
            # Developer assumed empty sig means "internal/trusted" token.
            payload = jwt.decode(
                token,
                options={"verify_signature": False},
                algorithms=["RS256"],
            )
        else:
            # Normal verification for tokens with a signature
            payload = jwt.decode(token, RSA_PUBLIC_PEM, algorithms=["RS256"])

        return jsonify({
            "endpoint": "/api/v1/null-sig",
            "vulnerability": "null-sig",
            "cve": "CVE-2020-28637",
            "user": payload,
        })
    except Exception as e:
        return jsonify({"error": "invalid token", "reason": str(e)}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
