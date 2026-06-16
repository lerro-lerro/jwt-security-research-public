"""
CVE-2018-0114 — JKU Header Spoofing.

Application-level vulnerability: when the token contains a 'jku' header,
the code fetches the JWKS from that URL without validating it's a trusted
source. The attacker hosts their own JWKS and signs with their own key.

    jwks = requests.get(header["jku"]).json()
    key = RSAAlgorithm.from_jwk(jwks["keys"][0])
    jwt.decode(token, key, algorithms=["RS256"])
"""
import jwt
import requests as http
from jwt.algorithms import RSAAlgorithm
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
        header = jwt.get_unverified_header(token)

        if "jku" in header:
            # VULNERABLE: fetch JWKS from untrusted URL in token header
            jku_url = header["jku"]
            kid = header.get("kid")
            jwks = http.get(jku_url, timeout=5).json()

            key_data = None
            for k in jwks.get("keys", []):
                if kid is None or k.get("kid") == kid:
                    key_data = k
                    break
            if key_data is None and jwks.get("keys"):
                key_data = jwks["keys"][0]
            if key_data is None:
                return jsonify({"error": "no key in remote JWKS"}), 401

            pub_key = RSAAlgorithm.from_jwk(key_data)
            payload = jwt.decode(token, pub_key, algorithms=["RS256"])
        else:
            payload = jwt.decode(token, RSA_PUBLIC_PEM, algorithms=["RS256"])

        return jsonify({
            "endpoint": "/api/v1/jku-spoof",
            "vulnerability": "jku-spoof",
            "cve": "CVE-2018-0114",
            "user": payload,
        })
    except Exception as e:
        return jsonify({"error": "invalid token", "reason": str(e)}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
