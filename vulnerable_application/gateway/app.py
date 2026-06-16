"""
Gateway — serves HTML pages, issues JWT cookies, exposes JWKS.
API requests are routed by nginx directly to backend services.
"""
from __future__ import annotations

import base64

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ── Load RSA key pair from shared volume ───────────────────────────────────

with open("/keys/rsa_private.pem", "rb") as f:
    PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)

PUBLIC_KEY = PRIVATE_KEY.public_key()
KID = "vuln-app-1"

def _b64url_uint(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()

_pub = PUBLIC_KEY.public_numbers()
PUBLIC_JWK = {
    "kty": "RSA",
    "use": "sig",
    "alg": "RS256",
    "kid": KID,
    "n": _b64url_uint(_pub.n),
    "e": _b64url_uint(_pub.e),
}

# ── JWT issuance ───────────────────────────────────────────────────────────

_CLAIMS = {"sub": "user1", "name": "Alice Tester", "role": "user"}

def _issue_jwt() -> str:
    return pyjwt.encode(_CLAIMS, PRIVATE_KEY, algorithm="RS256", headers={"kid": KID})


# ── Auto-issue JWT cookie on first HTML visit ─────────────────────────────

@app.after_request
def auto_set_jwt_cookie(response):
    if "text/html" in response.content_type and not request.cookies.get("session_token"):
        response.set_cookie("session_token", _issue_jwt(), httponly=False, samesite="Lax")
    return response


# ── JWKS endpoint ──────────────────────────────────────────────────────────

@app.route("/.well-known/jwks.json")
def jwks():
    return jsonify({"keys": [PUBLIC_JWK]})


# ── Vulnerability metadata ─────────────────────────────────────────────────

VULN_INFO = {
    "secure": {
        "title": "Secure (control)",
        "cve": "N/A",
        "lib": "PyJWT latest — jwt.decode(token, key, algorithms=['RS256'])",
        "description": "Correct RS256 verification — no vulnerability. "
                       "Used as a control endpoint to confirm the crawler "
                       "correctly fails here.",
    },
    "alg-none": {
        "title": "Algorithm None",
        "cve": "CVE-2015-9235",
        "lib": "jws@2.0.0 (Node.js) — jws.verify(token, key) trusts token's alg header",
        "description": "jws@2.0.0 trusts the token's alg header. When alg=none, "
                       "verification succeeds with any key, bypassing signature check.",
    },
    "null-sig": {
        "title": "Null / Empty Signature",
        "cve": "CVE-2020-28637",
        "lib": "PyJWT latest — jwt.decode(token, options={'verify_signature': False})",
        "description": "Application skips jwt.decode() signature verification when "
                       "the signature segment is empty. Common misconfiguration pattern.",
    },
    "blank-pw": {
        "title": "Blank HMAC Password",
        "cve": "CWE-321",
        "lib": "PyJWT latest — jwt.decode(token, '', algorithms=['HS256'])",
        "description": "Application verifies HS256 tokens with an empty-string HMAC "
                       "secret. Attacker changes alg to HS256 and signs with key=''.",
    },
    "psychic-sig": {
        "title": "Psychic Signature (ECDSA)",
        "cve": "CVE-2022-21449",
        "lib": "Java JDK 17.0.2 — Signature.getInstance('SHA256withECDSA').verify()",
        "description": "Java JDK 15-18 (unpatched) accepts ECDSA signatures with "
                       "r=0, s=0. Uses real vulnerable JDK in a Java container.",
    },
    "jku-spoof": {
        "title": "JKU Header Spoofing",
        "cve": "CVE-2018-0114",
        "lib": "PyJWT latest — RSAAlgorithm.from_jwk() + untrusted jku fetch",
        "description": "Application fetches the JWKS from the jku URL in the token "
                       "header without validating it's a trusted source.",
    },
    "jwk-inject": {
        "title": "Inline JWK Injection",
        "cve": "CVE-2018-0114",
        "lib": "node-jose@0.10.0 (Node.js) — allowEmbeddedKey defaults to true",
        "description": "node-jose@0.10.0 trusts JWK keys embedded in the token "
                       "header for verification. Attacker embeds their own public "
                       "key and signs with the matching private key.",
    },
}


# ── HTML pages ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html", vulns=VULN_INFO)

@app.route("/vuln/<slug>")
def vuln_page(slug):
    info = VULN_INFO.get(slug)
    if not info:
        return "Not found", 404
    return render_template("vuln_page.html", slug=slug, info=info)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
