#!/usr/bin/env python3
"""
test_random_signature.py - Unit tests for the RANDOM_SIGNATURE feature.

Tests:
  1. _randomize_signature produces a valid 3-part JWT
  2. Header and payload are preserved exactly
  3. Signature byte length matches the original
  4. Signature content is actually different (random)
  5. Works with different signature lengths (HS256=32B, RS256=256B, ES256=64B)
  6. Rejects malformed tokens
"""

import base64
import json
import os
import sys

# Import _randomize_signature directly to avoid pulling in heavy dependencies
# (cryptography, playwright, etc.) that are only available inside Docker.
import importlib.util
import types

_src_path = os.path.join(os.path.dirname(__file__), "..", "src", "attack_runner.py")

# Read only the _randomize_signature function source and execute it in isolation
import ast as _ast
import textwrap as _tw

with open(_src_path) as _f:
    _tree = _ast.parse(_f.read())

# Extract the function + needed imports
_ns: dict = {}
exec("import base64, secrets", _ns)
for _node in _ast.iter_child_nodes(_tree):
    if isinstance(_node, _ast.FunctionDef) and _node.name == "_randomize_signature":
        exec(compile(_ast.Module(body=[_node], type_ignores=[]), _src_path, "exec"), _ns)
        break

_randomize_signature = _ns["_randomize_signature"]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    padded = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(padded)


def _make_fake_jwt(header: dict, payload: dict, sig_bytes: bytes) -> str:
    """Build a JWT from raw parts (no real signing)."""
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    s = _b64url_encode(sig_bytes)
    return f"{h}.{p}.{s}"


def test_preserves_header_and_payload():
    """Header and payload must be byte-identical after randomization."""
    token = _make_fake_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "1234567890", "name": "John Doe", "iat": 1516239022},
        os.urandom(32),
    )
    result = _randomize_signature(token)
    orig_parts = token.split(".")
    new_parts = result.split(".")

    assert orig_parts[0] == new_parts[0], "Header was modified"
    assert orig_parts[1] == new_parts[1], "Payload was modified"
    print("[PASS] test_preserves_header_and_payload")


def test_signature_byte_length_hs256():
    """HS256 signature is 32 bytes; randomized version must also be 32 bytes."""
    sig = os.urandom(32)
    token = _make_fake_jwt({"alg": "HS256"}, {"sub": "x"}, sig)
    result = _randomize_signature(token)

    orig_sig_bytes = _b64url_decode(token.split(".")[2])
    new_sig_bytes = _b64url_decode(result.split(".")[2])

    assert len(orig_sig_bytes) == 32
    assert len(new_sig_bytes) == 32, f"Expected 32 bytes, got {len(new_sig_bytes)}"
    print("[PASS] test_signature_byte_length_hs256")


def test_signature_byte_length_rs256():
    """RS256 signature is 256 bytes; randomized version must also be 256 bytes."""
    sig = os.urandom(256)
    token = _make_fake_jwt({"alg": "RS256"}, {"sub": "x"}, sig)
    result = _randomize_signature(token)

    new_sig_bytes = _b64url_decode(result.split(".")[2])
    assert len(new_sig_bytes) == 256, f"Expected 256 bytes, got {len(new_sig_bytes)}"
    print("[PASS] test_signature_byte_length_rs256")


def test_signature_byte_length_es256():
    """ES256 signature is 64 bytes; randomized version must also be 64 bytes."""
    sig = os.urandom(64)
    token = _make_fake_jwt({"alg": "ES256"}, {"sub": "x"}, sig)
    result = _randomize_signature(token)

    new_sig_bytes = _b64url_decode(result.split(".")[2])
    assert len(new_sig_bytes) == 64, f"Expected 64 bytes, got {len(new_sig_bytes)}"
    print("[PASS] test_signature_byte_length_es256")


def test_signature_is_different():
    """The randomized signature must differ from the original."""
    sig = os.urandom(32)
    token = _make_fake_jwt({"alg": "HS256"}, {"sub": "x"}, sig)

    # Run multiple times to guard against astronomically unlikely collision
    for _ in range(5):
        result = _randomize_signature(token)
        if result.split(".")[2] != token.split(".")[2]:
            print("[PASS] test_signature_is_different")
            return

    assert False, "Randomized signature matched original in 5 attempts"


def test_output_is_valid_jwt_structure():
    """Output must be exactly 3 dot-separated base64url parts."""
    token = _make_fake_jwt({"alg": "HS256"}, {"sub": "x"}, os.urandom(32))
    result = _randomize_signature(token)
    parts = result.split(".")

    assert len(parts) == 3, f"Expected 3 parts, got {len(parts)}"
    # Each part must be valid base64url (decodable)
    for i, part in enumerate(parts):
        try:
            _b64url_decode(part)
        except Exception as e:
            assert False, f"Part {i} is not valid base64url: {e}"
    print("[PASS] test_output_is_valid_jwt_structure")


def test_rejects_malformed_token():
    """Tokens with != 3 parts should raise ValueError."""
    for bad_token in ["eyJhbGci.eyJzdWIi", "not-a-jwt", "a.b.c.d"]:
        try:
            _randomize_signature(bad_token)
            if len(bad_token.split(".")) != 3:
                assert False, f"Should have rejected: {bad_token}"
        except ValueError:
            pass  # expected
    print("[PASS] test_rejects_malformed_token")


def test_determinism_guard():
    """Two calls with the same token should produce different signatures."""
    token = _make_fake_jwt({"alg": "HS256"}, {"sub": "x"}, os.urandom(32))
    r1 = _randomize_signature(token)
    r2 = _randomize_signature(token)

    assert r1.split(".")[2] != r2.split(".")[2], "Two randomizations produced identical signatures"
    print("[PASS] test_determinism_guard")


def test_real_world_jwt():
    """Test with an actual jwt.io example token (HS256, 32-byte signature)."""
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    result = _randomize_signature(token)
    parts = result.split(".")

    # Header/payload unchanged
    assert parts[0] == "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    assert parts[1] == "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"

    # Signature changed, same byte length
    orig_sig_len = len(_b64url_decode("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"))
    new_sig_len = len(_b64url_decode(parts[2]))
    assert orig_sig_len == new_sig_len, f"Byte length mismatch: {orig_sig_len} vs {new_sig_len}"
    assert parts[2] != "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    print("[PASS] test_real_world_jwt")


if __name__ == "__main__":
    test_preserves_header_and_payload()
    test_signature_byte_length_hs256()
    test_signature_byte_length_rs256()
    test_signature_byte_length_es256()
    test_signature_is_different()
    test_output_is_valid_jwt_structure()
    test_rejects_malformed_token()
    test_determinism_guard()
    test_real_world_jwt()
    print("\nAll tests passed!")
