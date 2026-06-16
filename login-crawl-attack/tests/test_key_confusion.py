#!/usr/bin/env python3
"""
test_key_confusion.py - Unit tests for key recovery and key confusion attack.

Tests:
  1. key_confusion_attack.py: generates variants via jwt_tool -X k
  2. key_recovery.py: recovers RSA public key from 2 JWT signatures (mathematical recovery)
"""

import base64
import json
import os
import sys
import tempfile

# Add src/ to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.b64decode(s)


def _make_rs256_jwt(private_key, payload: dict, kid: str = None, extra_headers: dict = None) -> str:
    """Create a real RS256 JWT signed by the given private key."""
    header = {"alg": "RS256", "typ": "JWT"}
    if kid:
        header["kid"] = kid
    if extra_headers:
        header.update(extra_headers)
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    sig = private_key.sign(
        signing_input,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    sig_b64 = _b64url_encode(sig)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _make_self_signed_cert(private_key):
    """Create a self-signed X.509 certificate for testing."""
    from cryptography import x509 as x509_mod
    from cryptography.x509.oid import NameOID
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509_mod.Name([
        x509_mod.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
    ])
    cert = (
        x509_mod.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509_mod.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(private_key, hashes.SHA256(), default_backend())
    )
    return cert


def test_get_jwt_header():
    """Test that _get_jwt_header extracts the full header including kid."""
    from key_recovery import _get_jwt_header

    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    token = _make_rs256_jwt(private_key, {"sub": "test"}, kid="my-key-id")
    header = _get_jwt_header(token)

    assert header["alg"] == "RS256"
    assert header["kid"] == "my-key-id"
    assert header["typ"] == "JWT"
    print("[PASS] test_get_jwt_header")


def test_kid_matching():
    """Test that _select_best_rsa_key matches kid from tokens."""
    from key_recovery import _extract_kid_values, _select_best_rsa_key

    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )

    # Create tokens with a specific kid
    token1 = _make_rs256_jwt(private_key, {"sub": "user1"}, kid="key-2")
    token2 = _make_rs256_jwt(private_key, {"sub": "user2"}, kid="key-2")

    # Extract kid values
    kids = _extract_kid_values([token1, token2])
    assert kids == ["key-2"], f"Expected ['key-2'], got {kids}"

    # Simulate JWKS with multiple keys
    rsa_keys = [
        {"kty": "RSA", "kid": "key-1", "n": "aaa", "e": "AQAB"},
        {"kty": "RSA", "kid": "key-2", "n": "bbb", "e": "AQAB"},
        {"kty": "RSA", "kid": "key-3", "n": "ccc", "e": "AQAB"},
    ]

    # Should select key-2, not key-1
    selected = _select_best_rsa_key(rsa_keys, kids)
    assert selected["kid"] == "key-2", f"Expected key-2, got {selected['kid']}"

    # With no kid match, should fall back to first key
    selected_fallback = _select_best_rsa_key(rsa_keys, ["nonexistent"])
    assert selected_fallback["kid"] == "key-1", f"Expected key-1 fallback, got {selected_fallback['kid']}"

    # With no kids at all, should fall back to first key
    selected_empty = _select_best_rsa_key(rsa_keys, [])
    assert selected_empty["kid"] == "key-1", f"Expected key-1 fallback, got {selected_empty['kid']}"

    print("[PASS] test_kid_matching")


def test_x5c_key_extraction():
    """Test that keys are extracted from x5c JWT headers."""
    from key_recovery import _try_extract_keys_from_jwt_headers

    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    pub_key = private_key.public_key()
    expected_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    # Create a self-signed cert and embed it in x5c
    cert = _make_self_signed_cert(private_key)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    x5c_value = [base64.b64encode(cert_der).decode("ascii")]

    token = _make_rs256_jwt(
        private_key, {"sub": "test"}, extra_headers={"x5c": x5c_value}
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        results, seen_fps = _try_extract_keys_from_jwt_headers(
            [token], "test.example.com", tmpdir
        )

        assert len(results) == 1, f"Expected 1 key from x5c, got {len(results)}"
        key = results[0]
        assert "x5c" in key.source
        assert key.method == "x5c"
        assert key.verified is True, "Key should verify its own token"
        assert key.is_tls is False

        with open(key.pem_path) as f:
            recovered_pem = f.read()
        assert recovered_pem.strip() == expected_pem.strip(), "x5c PEM doesn't match"

    print("[PASS] test_x5c_key_extraction")


def test_deduplication():
    """Test that duplicate keys from different sources are deduplicated."""
    from key_recovery import _try_extract_keys_from_jwt_headers, _pem_fingerprint

    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )

    # Create cert and embed in x5c
    cert = _make_self_signed_cert(private_key)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    x5c_value = [base64.b64encode(cert_der).decode("ascii")]

    # Two tokens with the same x5c cert
    token1 = _make_rs256_jwt(
        private_key, {"sub": "user1"}, extra_headers={"x5c": x5c_value}
    )
    token2 = _make_rs256_jwt(
        private_key, {"sub": "user2"}, extra_headers={"x5c": x5c_value}
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        results, seen_fps = _try_extract_keys_from_jwt_headers(
            [token1, token2], "test.example.com", tmpdir
        )

        # Should deduplicate to 1 key
        assert len(results) == 1, f"Expected 1 deduplicated key, got {len(results)}"
        assert len(seen_fps) == 1

    print("[PASS] test_deduplication")


def test_key_confusion_attack():
    """Test that key confusion generates variants via jwt_tool."""
    from key_confusion_attack import run_key_confusion_attack

    # Generate a test RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    pub_key = private_key.public_key()
    pem_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Create a test JWT (RS256)
    token = _make_rs256_jwt(private_key, {"sub": "1234567890", "name": "Test User", "admin": True})

    # Write PEM to temp file
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".pem", delete=False) as f:
        f.write(pem_bytes)
        pem_path = f.name

    try:
        variants = run_key_confusion_attack(token, pem_path)

        # jwt_tool -X k should produce at least one key confusion variant
        assert len(variants) > 0, f"Expected at least 1 variant, got {len(variants)}"

        # All variants should be labeled as key_confusion
        for mutated_token, label in variants:
            assert "key_confusion" in label, f"Unexpected label: {label}"
            # Each variant should be a valid JWT structure (3 dot-separated parts)
            parts = mutated_token.split(".")
            assert len(parts) == 3, f"Invalid JWT format: {mutated_token[:50]}..."
            # Should differ from original
            assert mutated_token != token, "Variant should differ from original token"

        print(f"[PASS] test_key_confusion_attack ({len(variants)} variants generated)")

    finally:
        os.unlink(pem_path)


def test_key_recovery_from_signatures():
    """Test mathematical RSA key recovery from 2 JWT signatures."""
    try:
        import gmpy2
    except ImportError:
        print("[SKIP] test_key_recovery_from_signatures (gmpy2 not installed)")
        return

    from key_recovery import try_recover_public_key

    # Generate a test RSA key pair (2048-bit)
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    pub_key = private_key.public_key()
    pub_numbers = pub_key.public_numbers()
    expected_n = pub_numbers.n

    # Create 2 RS256 JWTs with different payloads
    token1 = _make_rs256_jwt(private_key, {"sub": "user1", "iat": 1000000})
    token2 = _make_rs256_jwt(private_key, {"sub": "user2", "iat": 2000000})

    with tempfile.TemporaryDirectory() as tmpdir:
        result = try_recover_public_key([token1, token2], tmpdir)

        assert result is not None, "Key recovery returned None"
        assert os.path.exists(result), f"PEM file not found: {result}"

        # Load the recovered key and compare
        with open(result, "rb") as f:
            recovered_key = serialization.load_pem_public_key(f.read(), backend=default_backend())

        recovered_n = recovered_key.public_numbers().n
        assert recovered_n == expected_n, "Recovered modulus does not match original"

        print("[PASS] test_key_recovery_from_signatures")


def test_key_confusion_end_to_end():
    """End-to-end: recover key from JWTs, then generate confusion variants via jwt_tool."""
    try:
        import gmpy2
    except ImportError:
        print("[SKIP] test_key_confusion_end_to_end (gmpy2 not installed)")
        return

    from key_recovery import try_recover_public_key
    from key_confusion_attack import run_key_confusion_attack

    # Generate key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )

    # Create tokens
    token1 = _make_rs256_jwt(private_key, {"sub": "alice", "role": "admin"})
    token2 = _make_rs256_jwt(private_key, {"sub": "bob", "role": "user"})

    with tempfile.TemporaryDirectory() as tmpdir:
        # Step 1: Recover key
        pem_path = try_recover_public_key([token1, token2], tmpdir)
        assert pem_path is not None, "Key recovery failed"

        # Step 2: Generate confusion variants via jwt_tool
        variants = run_key_confusion_attack(token1, pem_path)
        assert len(variants) > 0, f"Expected at least 1 variant, got {len(variants)}"

        # All variants should differ from original and be valid JWTs
        for mutated_token, label in variants:
            assert mutated_token != token1, "Variant should differ from original"
            parts = mutated_token.split(".")
            assert len(parts) == 3, f"Invalid JWT structure"

        print(f"[PASS] test_key_confusion_end_to_end ({len(variants)} variants)")


if __name__ == "__main__":
    test_get_jwt_header()
    test_kid_matching()
    test_x5c_key_extraction()
    test_deduplication()
    test_key_confusion_attack()
    test_key_recovery_from_signatures()
    test_key_confusion_end_to_end()
    print("\nAll tests passed!")
