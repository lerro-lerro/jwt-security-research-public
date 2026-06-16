#!/usr/bin/env python3
"""
key_recovery.py - Discover target's RSA public keys for algorithm confusion attacks.

Multiple approaches, tried in order of reliability:
  1) Extract from JWT headers (x5c inline cert, jku/x5u URLs)
  2) Extract from TLS certificate of the target host
  3) Fetch from well-known JWKS/OIDC endpoints on the target host
  4) Mathematically recover the RSA modulus from 2+ RS256 JWT signatures
"""

import base64
import dataclasses
import hashlib
import json
import logging
import os
import ssl
import socket
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger("jwt_crawler")


@dataclasses.dataclass
class DiscoveredKey:
    """Rich metadata for a discovered RSA public key."""
    pem_path: str
    source: str          # human-readable description of how the key was found
    method: str          # one of: x5c, jku, x5u, tls, jwks, oidc_jwks, mathematical_recovery
    verified: bool       # True if the key successfully validates at least one JWT signature
    is_tls: bool         # True if this key came from the TLS certificate
    jku_origin_mismatch: Optional[str] = None  # set to the foreign host if jku/x5u URL differs from target

# Common paths where JWKS or OIDC discovery documents are served
WELL_KNOWN_PATHS = [
    "/.well-known/jwks.json",
    "/.well-known/openid-configuration",
    "/oauth2/.well-known/jwks.json",
    "/oauth/discovery/keys",
    "/.well-known/openid-configuration/jwks",
    "/api/.well-known/jwks.json",
    "/realms/master/protocol/openid-connect/certs",  # Keycloak
    "/v1/keys",
    "/oauth/jwks",
    "/oidc/jwks",
    "/.well-known/keys",
    "/certs",
    "/jwks",
    "/keys",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _b64url_decode(s: str) -> bytes:
    """Base64url decode with padding fix."""
    s = s.replace("-", "+").replace("_", "/")
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.b64decode(s)


def _int_from_b64url(s: str) -> int:
    """Decode base64url string to integer."""
    return int.from_bytes(_b64url_decode(s), byteorder="big")


def _get_jwt_header(token: str) -> dict:
    """Extract the full header dict from a JWT."""
    header_b64 = token.split(".")[0]
    return json.loads(_b64url_decode(header_b64))


def _get_jwt_alg(token: str) -> str:
    """Extract the algorithm from a JWT header."""
    return _get_jwt_header(token).get("alg", "")


def _extract_kid_values(tokens: List[str]) -> List[str]:
    """Extract unique kid values from a list of JWT tokens."""
    kids = []
    for tok in tokens:
        try:
            header = _get_jwt_header(tok)
            kid = header.get("kid")
            if kid and kid not in kids:
                kids.append(kid)
        except Exception:
            continue
    return kids


def _pubkey_to_pem(pub_key) -> str:
    """Convert a cryptography public key object to PEM string."""
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _pem_fingerprint(pem_text: str) -> str:
    """SHA-256 fingerprint of a PEM key for deduplication."""
    return hashlib.sha256(pem_text.strip().encode()).hexdigest()


def _extract_rsa_pubkeys_from_jwks(jwks_data: dict) -> List[dict]:
    """Extract RSA key entries from a JWKS document."""
    keys = []
    for key in jwks_data.get("keys", []):
        if key.get("kty") == "RSA" and "n" in key and "e" in key:
            keys.append(key)
    return keys


def _jwk_to_pem(jwk: dict) -> str:
    """Convert an RSA JWK to PEM format."""
    n = _int_from_b64url(jwk["n"])
    e = _int_from_b64url(jwk["e"])
    pub_key = rsa_mod.RSAPublicNumbers(e, n).public_key(default_backend())
    return _pubkey_to_pem(pub_key)


def _select_best_rsa_key(rsa_keys: List[dict], token_kids: List[str]) -> dict:
    """Select the best RSA key from JWKS, preferring kid matches from tokens."""
    if token_kids:
        for key in rsa_keys:
            if key.get("kid") in token_kids:
                return key
    return rsa_keys[0]


def _save_pem(pem_text: str, key_dir: str, label: str) -> str:
    """Save a PEM key to disk and return the path."""
    filename = f"pubkey_{label}.pem"
    pem_path = os.path.join(key_dir, filename)
    with open(pem_path, "w") as f:
        f.write(pem_text)
    return pem_path


def _verify_key_against_tokens(pem_text: str, tokens: List[str]) -> bool:
    """Check if an RSA public key can verify any of the provided JWT signatures."""
    hash_map = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}

    try:
        pub_key = serialization.load_pem_public_key(pem_text.encode(), backend=default_backend())
    except Exception:
        return False

    for token in tokens:
        try:
            parts = token.split(".")
            if len(parts) != 3:
                continue
            alg = _get_jwt_alg(token)
            if alg not in hash_map:
                continue
            message = f"{parts[0]}.{parts[1]}".encode("ascii")
            signature = _b64url_decode(parts[2])
            pub_key.verify(signature, message, asym_padding.PKCS1v15(), hash_map[alg])
            return True
        except Exception:
            continue
    return False


def _check_origin_mismatch(url: str, target_host: str) -> Optional[str]:
    """Return the foreign hostname if url points to a different host than target_host, else None."""
    try:
        parsed = urlparse(url)
        url_host = parsed.hostname or ""
        # Strip port from target_host for comparison
        target_hostname = target_host.rsplit(":", 1)[0] if ":" in target_host else target_host
        if url_host.lower() != target_hostname.lower():
            return url_host
    except Exception:
        pass
    return None


def _save_origin_mismatch_file(key_dir: str, label: str, url: str, foreign_host: str) -> str:
    """Save a file flagging that a key was fetched from a different host."""
    filepath = os.path.join(key_dir, f"origin_mismatch_{label}.txt")
    with open(filepath, "w") as f:
        f.write(f"Key fetched from a host different from the target.\n")
        f.write(f"URL: {url}\n")
        f.write(f"Foreign host: {foreign_host}\n")
    return filepath


def _save_key_metadata(key: "DiscoveredKey", key_dir: str) -> str:
    """Save a JSON metadata file alongside the PEM file."""
    base = os.path.splitext(os.path.basename(key.pem_path))[0]
    meta_path = os.path.join(key_dir, f"{base}.meta.json")
    meta = {
        "source": key.source,
        "method": key.method,
        "verified": key.verified,
        "is_tls": key.is_tls,
    }
    if key.jku_origin_mismatch:
        meta["jku_origin_mismatch"] = key.jku_origin_mismatch
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)
    return meta_path


# ---------------------------------------------------------------------------
# Method 1: Extract keys from JWT headers (x5c, jku, x5u)
# ---------------------------------------------------------------------------

def _try_extract_keys_from_jwt_headers(
    tokens: List[str], host: str, key_dir: str, timeout: int = 5
) -> List[DiscoveredKey]:
    """
    Extract RSA public keys from JWT header fields: x5c, jku, x5u.

    Returns list of DiscoveredKey objects.
    """
    results: List[DiscoveredKey] = []
    seen_fps: set = set()

    for tok in tokens:
        try:
            header = _get_jwt_header(tok)
        except Exception:
            continue

        # x5c: inline X.509 certificate chain
        x5c = header.get("x5c")
        if x5c and isinstance(x5c, list) and len(x5c) > 0:
            try:
                cert_der = base64.b64decode(x5c[0])
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                pub_key = cert.public_key()
                if isinstance(pub_key, RSAPublicKey):
                    pem_text = _pubkey_to_pem(pub_key)
                    fp = _pem_fingerprint(pem_text)
                    if fp not in seen_fps:
                        seen_fps.add(fp)
                        path = _save_pem(pem_text, key_dir, f"x5c_{len(results)}")
                        verified = _verify_key_against_tokens(pem_text, tokens)
                        key = DiscoveredKey(
                            pem_path=path, source="x5c header", method="x5c",
                            verified=verified, is_tls=False,
                        )
                        results.append(key)
                        logger.info(f"Extracted RSA public key from JWT x5c header (verified={verified})")
            except Exception as ex:
                logger.debug(f"Failed to extract key from x5c: {ex}")

        # jku: JWK Set URL
        jku = header.get("jku")
        if jku and isinstance(jku, str):
            try:
                resp = requests.get(jku, timeout=timeout, verify=False, allow_redirects=True)
                if resp.status_code == 200:
                    jwks_data = resp.json()
                    rsa_keys = _extract_rsa_pubkeys_from_jwks(jwks_data)
                    foreign_host = _check_origin_mismatch(jku, host)
                    for jwk in rsa_keys:
                        pem_text = _jwk_to_pem(jwk)
                        fp = _pem_fingerprint(pem_text)
                        if fp not in seen_fps:
                            seen_fps.add(fp)
                            kid = jwk.get("kid", "unknown")
                            label = f"jku_{kid}_{len(results)}"
                            path = _save_pem(pem_text, key_dir, label)
                            verified = _verify_key_against_tokens(pem_text, tokens)
                            key = DiscoveredKey(
                                pem_path=path, source=f"jku header -> {jku}",
                                method="jku", verified=verified, is_tls=False,
                                jku_origin_mismatch=foreign_host,
                            )
                            if foreign_host:
                                _save_origin_mismatch_file(key_dir, label, jku, foreign_host)
                                logger.info(
                                    f"Fetched RSA key (kid={kid}) from jku: {jku} "
                                    f"[ORIGIN MISMATCH: {foreign_host}] (verified={verified})"
                                )
                            else:
                                logger.info(f"Fetched RSA key (kid={kid}) from jku: {jku} (verified={verified})")
                            results.append(key)
            except Exception as ex:
                logger.debug(f"Failed to fetch key from jku {jku}: {ex}")

        # x5u: X.509 certificate URL
        x5u = header.get("x5u")
        if x5u and isinstance(x5u, str):
            try:
                resp = requests.get(x5u, timeout=timeout, verify=False, allow_redirects=True)
                if resp.status_code == 200:
                    cert_data = resp.content
                    # Try PEM first, then DER
                    try:
                        cert = x509.load_pem_x509_certificate(cert_data, default_backend())
                    except Exception:
                        cert = x509.load_der_x509_certificate(cert_data, default_backend())
                    pub_key = cert.public_key()
                    if isinstance(pub_key, RSAPublicKey):
                        pem_text = _pubkey_to_pem(pub_key)
                        fp = _pem_fingerprint(pem_text)
                        if fp not in seen_fps:
                            seen_fps.add(fp)
                            label = f"x5u_{len(results)}"
                            path = _save_pem(pem_text, key_dir, label)
                            verified = _verify_key_against_tokens(pem_text, tokens)
                            foreign_host = _check_origin_mismatch(x5u, host)
                            key = DiscoveredKey(
                                pem_path=path, source=f"x5u header -> {x5u}",
                                method="x5u", verified=verified, is_tls=False,
                                jku_origin_mismatch=foreign_host,
                            )
                            if foreign_host:
                                _save_origin_mismatch_file(key_dir, label, x5u, foreign_host)
                                logger.info(
                                    f"Fetched RSA key from x5u: {x5u} "
                                    f"[ORIGIN MISMATCH: {foreign_host}] (verified={verified})"
                                )
                            else:
                                logger.info(f"Fetched RSA key from x5u: {x5u} (verified={verified})")
                            results.append(key)
            except Exception as ex:
                logger.debug(f"Failed to fetch key from x5u {x5u}: {ex}")

    return results, seen_fps


# ---------------------------------------------------------------------------
# Method 2: Extract key from TLS certificate
# ---------------------------------------------------------------------------

def _try_extract_key_from_tls(
    host: str, key_dir: str, tokens: List[str], seen_fps: set
) -> List[DiscoveredKey]:
    """
    Extract the RSA public key from the host's TLS certificate.

    Some misconfigured servers reuse the same RSA keypair for TLS and JWT signing.

    Returns list of DiscoveredKey objects (always with is_tls=True).
    """
    results: List[DiscoveredKey] = []

    # Parse host:port
    if ":" in host:
        hostname, port_str = host.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            hostname, port = host, 443
    else:
        hostname, port = host, 443

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)

        if der_cert:
            cert = x509.load_der_x509_certificate(der_cert, default_backend())
            pub_key = cert.public_key()
            if isinstance(pub_key, RSAPublicKey):
                pem_text = _pubkey_to_pem(pub_key)
                fp = _pem_fingerprint(pem_text)
                if fp not in seen_fps:
                    seen_fps.add(fp)
                    path = _save_pem(pem_text, key_dir, "tls_cert")
                    verified = _verify_key_against_tokens(pem_text, tokens)
                    key = DiscoveredKey(
                        pem_path=path,
                        source=f"TLS certificate ({hostname}:{port})",
                        method="tls",
                        verified=verified,
                        is_tls=True,
                    )
                    results.append(key)
                    logger.info(
                        f"Extracted RSA public key from TLS certificate of "
                        f"{hostname}:{port} (verified={verified})"
                    )
                else:
                    logger.debug("TLS certificate key is a duplicate of an already-found key")
    except Exception as ex:
        logger.debug(f"Failed to extract key from TLS certificate of {hostname}:{port}: {ex}")

    return results


# ---------------------------------------------------------------------------
# Method 3: Fetch from well-known JWKS/OIDC endpoints
# ---------------------------------------------------------------------------

def _try_fetch_from_well_known(
    host: str, key_dir: str, tokens: List[str], seen_fps: set, timeout: int = 5
) -> List[DiscoveredKey]:
    """
    Fetch RSA public keys from well-known JWKS/OIDC endpoints.

    Returns list of DiscoveredKey objects.
    """
    results: List[DiscoveredKey] = []
    token_kids = _extract_kid_values(tokens) if tokens else []

    for scheme in ("https", "http"):
        for wk_path in WELL_KNOWN_PATHS:
            url = f"{scheme}://{host}{wk_path}"
            try:
                resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
                if resp.status_code != 200:
                    continue

                data = resp.json()

                # Handle OIDC discovery document -> follow jwks_uri
                is_oidc = "jwks_uri" in data
                if is_oidc:
                    try:
                        jwks_resp = requests.get(
                            data["jwks_uri"], timeout=timeout, verify=False, allow_redirects=True
                        )
                        if jwks_resp.status_code == 200:
                            data = jwks_resp.json()
                    except Exception:
                        continue

                # Try to extract RSA keys from JWKS
                rsa_keys = _extract_rsa_pubkeys_from_jwks(data)
                if not rsa_keys:
                    if data.get("kty") == "RSA" and "n" in data and "e" in data:
                        rsa_keys = [data]

                if not rsa_keys:
                    continue

                # Add all unique RSA keys, but put kid-matched ones first
                ordered = []
                if token_kids:
                    matched = [k for k in rsa_keys if k.get("kid") in token_kids]
                    unmatched = [k for k in rsa_keys if k.get("kid") not in token_kids]
                    ordered = matched + unmatched
                else:
                    ordered = rsa_keys

                for jwk in ordered:
                    try:
                        pem_text = _jwk_to_pem(jwk)
                        fp = _pem_fingerprint(pem_text)
                        if fp not in seen_fps:
                            seen_fps.add(fp)
                            kid = jwk.get("kid", "unknown")
                            label = f"jwks_{kid}_{len(results)}"
                            pem_path = _save_pem(pem_text, key_dir, label)
                            verified = _verify_key_against_tokens(pem_text, tokens)
                            method = "oidc_jwks" if is_oidc else "jwks"
                            key = DiscoveredKey(
                                pem_path=pem_path,
                                source=f"JWKS endpoint {url} (kid={kid})",
                                method=method,
                                verified=verified,
                                is_tls=False,
                            )
                            results.append(key)
                            logger.info(f"Fetched RSA key (kid={kid}) from {url} (verified={verified})")
                    except Exception as ex:
                        logger.debug(f"Failed to convert JWK to PEM: {ex}")

                if results:
                    return results

            except (requests.RequestException, json.JSONDecodeError, ValueError):
                continue

    return results


# ---------------------------------------------------------------------------
# Method 4: Mathematical recovery from JWT signatures
# ---------------------------------------------------------------------------

def _get_jwt_hash_and_sig(token: str) -> tuple:
    """
    Extract the message hash and signature from an RS256 JWT.
    Returns (hash_bytes, sig_int, alg).
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")

    message = f"{parts[0]}.{parts[1]}".encode("ascii")
    sig_bytes = _b64url_decode(parts[2])

    alg = _get_jwt_alg(token)
    if alg == "RS256":
        h = hashlib.sha256(message).digest()
    elif alg == "RS384":
        h = hashlib.sha384(message).digest()
    elif alg == "RS512":
        h = hashlib.sha512(message).digest()
    else:
        raise ValueError(f"Unsupported algorithm: {alg}")

    sig_int = int.from_bytes(sig_bytes, byteorder="big")
    return h, sig_int, alg


def _pkcs1_v15_encode(hash_bytes: bytes, alg: str, key_size_bytes: int) -> int:
    """
    Construct the PKCS#1 v1.5 padded message that RSA signs.
    This is what sig^e mod n should equal.
    """
    digest_info_prefix = {
        "RS256": bytes.fromhex("3031300d060960864801650304020105000420"),
        "RS384": bytes.fromhex("3041300d060960864801650304020205000430"),
        "RS512": bytes.fromhex("3051300d060960864801650304020305000440"),
    }

    prefix = digest_info_prefix[alg]
    t = prefix + hash_bytes
    ps_len = key_size_bytes - len(t) - 3
    if ps_len < 8:
        raise ValueError("Key too short for this hash")

    padded = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return int.from_bytes(padded, byteorder="big")


class _RecoveryTimeout(Exception):
    """Raised when mathematical key recovery exceeds time limit."""
    pass


def _recovery_alarm_handler(signum, frame):
    raise _RecoveryTimeout("Mathematical key recovery timed out")


def _try_recover_from_signatures(
    tokens: List[str], key_dir: str, seen_fps: set,
    public_exponents: tuple = (65537, 3),
    timeout_seconds: int = 60,
) -> List[DiscoveredKey]:
    """
    Recover the RSA public key from 2+ RS256/RS384/RS512 JWT signatures.

    Uses the mathematical property: sig^e - pad(hash) ≡ 0 (mod n)
    GCD of two such values reveals n.

    Tokens are grouped by algorithm before recovery to avoid mixing
    different PKCS#1 v1.5 paddings in the GCD computation.

    Returns list of DiscoveredKey objects (always verified=True since
    mathematical recovery validates against signatures).
    """
    import signal
    from collections import defaultdict

    results: List[DiscoveredKey] = []

    # Group tokens by algorithm — mixing algorithms corrupts the GCD
    tokens_by_alg: Dict[str, List[str]] = defaultdict(list)
    for tok in tokens:
        try:
            alg = _get_jwt_alg(tok)
            if alg in ("RS256", "RS384", "RS512"):
                tokens_by_alg[alg].append(tok)
        except Exception:
            continue

    total_rsa = sum(len(v) for v in tokens_by_alg.values())
    if total_rsa < 2:
        logger.debug(f"Key recovery needs 2+ RS* tokens, got {total_rsa}")
        return results

    # Filter to algorithm groups with enough tokens for GCD
    eligible_groups = {alg: toks for alg, toks in tokens_by_alg.items() if len(toks) >= 2}
    if not eligible_groups:
        logger.debug(
            f"No algorithm group has 2+ tokens for GCD recovery "
            f"(groups: {', '.join(f'{a}={len(t)}' for a, t in tokens_by_alg.items())})"
        )
        return results

    try:
        import gmpy2
    except ImportError:
        logger.warning("gmpy2 not available, skipping mathematical key recovery")
        return results

    # Set up timeout to prevent worker hangs on pathological inputs
    old_handler = signal.signal(signal.SIGALRM, _recovery_alarm_handler)
    signal.alarm(timeout_seconds)

    try:
        for alg_group, alg_tokens in eligible_groups.items():
            logger.debug(f"Attempting key recovery from {len(alg_tokens)} {alg_group} tokens")

            for e in public_exponents:
                if e == 65537:
                    logger.debug(
                        "Trying e=65537 key recovery (this may be slow due to large exponentiation)"
                    )

                for key_size_bits in (2048, 4096, 1024, 3072):
                    key_size_bytes = key_size_bits // 8

                    values = []
                    try:
                        for tok in alg_tokens[:4]:
                            hash_bytes, sig_int, tok_alg = _get_jwt_hash_and_sig(tok)
                            padded_int = _pkcs1_v15_encode(hash_bytes, tok_alg, key_size_bytes)
                            val = gmpy2.mpz(sig_int) ** e - gmpy2.mpz(padded_int)
                            if val != 0:
                                values.append(val)
                    except _RecoveryTimeout:
                        raise  # Re-raise timeout
                    except Exception as ex:
                        logger.debug(f"Key recovery failed for e={e}, {key_size_bits}-bit: {ex}")
                        continue

                    if len(values) < 2:
                        continue

                    n = abs(values[0])
                    for v in values[1:]:
                        n = gmpy2.gcd(n, abs(v))

                    if n <= 1:
                        continue

                    for small_prime in range(2, 10000):
                        while n % small_prime == 0 and n > small_prime:
                            n = n // small_prime

                    n_int = int(n)
                    n_bit_length = n_int.bit_length()

                    if abs(n_bit_length - key_size_bits) > 10:
                        continue

                    # Validate recovered key against the first token in this alg group
                    try:
                        hash_bytes, sig_int, tok_alg = _get_jwt_hash_and_sig(alg_tokens[0])
                        padded_int = _pkcs1_v15_encode(hash_bytes, tok_alg, key_size_bytes)
                        if pow(sig_int, e, n_int) != padded_int:
                            continue
                    except _RecoveryTimeout:
                        raise
                    except Exception:
                        continue

                    try:
                        pub_numbers = rsa_mod.RSAPublicNumbers(e, n_int)
                        pub_key = pub_numbers.public_key(default_backend())
                        pem_text = _pubkey_to_pem(pub_key)
                        fp = _pem_fingerprint(pem_text)
                        if fp not in seen_fps:
                            seen_fps.add(fp)
                            path = _save_pem(pem_text, key_dir, f"recovered_e{e}_{n_bit_length}bit")
                            source = f"mathematical recovery ({n_bit_length}-bit, e={e}, from {alg_group})"
                            key = DiscoveredKey(
                                pem_path=path, source=source,
                                method="mathematical_recovery",
                                verified=True, is_tls=False,
                            )
                            results.append(key)
                            logger.info(
                                f"Recovered RSA public key ({n_bit_length}-bit, e={e}) "
                                f"from {len(alg_tokens)} {alg_group} JWT signatures"
                            )
                        return results
                    except _RecoveryTimeout:
                        raise
                    except Exception as ex:
                        logger.debug(f"Failed to construct public key: {ex}")
                        continue

    except _RecoveryTimeout:
        logger.warning(
            f"Mathematical key recovery timed out after {timeout_seconds}s, "
            f"skipping remaining attempts"
        )
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)

    if not results:
        logger.debug("Mathematical key recovery failed for all key sizes and exponents")
    return results


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# Keep old names for backward compatibility with existing callers
def try_fetch_public_key(
    host: str, key_dir: str, tokens: Optional[List[str]] = None, timeout: int = 5
) -> Optional[str]:
    """Fetch the target's RSA public key from well-known endpoints.
    Returns path to first PEM file found, or None."""
    os.makedirs(key_dir, exist_ok=True)
    seen: set = set()
    results = _try_fetch_from_well_known(host, key_dir, tokens or [], seen, timeout)
    return results[0].pem_path if results else None


def try_recover_public_key(
    tokens: List[str], key_dir: str, public_exponents: tuple = (65537, 3)
) -> Optional[str]:
    """Recover the RSA public key from JWT signatures.
    Returns path to PEM file, or None."""
    os.makedirs(key_dir, exist_ok=True)
    seen: set = set()
    results = _try_recover_from_signatures(tokens, key_dir, seen, public_exponents)
    return results[0].pem_path if results else None


def discover_all_public_keys(
    host: str, tokens: List[str], key_dir: str
) -> List[DiscoveredKey]:
    """
    Discover ALL unique RSA public keys for the target using every method:
      1. JWT header fields (x5c, jku, x5u)
      2. TLS certificate
      3. Well-known JWKS/OIDC endpoints
      4. Mathematical recovery from signatures

    Returns list of DiscoveredKey objects, deduplicated.
    Keys are sorted so that verified non-TLS keys come first, then
    unverified non-TLS, then TLS keys (verified TLS before unverified TLS).
    Each key gets a .meta.json file saved alongside its PEM.
    """
    os.makedirs(key_dir, exist_ok=True)
    all_keys: List[DiscoveredKey] = []
    seen_fps: set = set()

    # Method 1: JWT header fields (x5c, jku, x5u)
    jwt_keys, seen_fps = _try_extract_keys_from_jwt_headers(tokens, host, key_dir)
    all_keys.extend(jwt_keys)

    # Method 2: TLS certificate (kept separate, always at the end)
    tls_keys = _try_extract_key_from_tls(host, key_dir, tokens, seen_fps)
    all_keys.extend(tls_keys)

    # Method 3: Well-known JWKS/OIDC endpoints
    jwks_keys = _try_fetch_from_well_known(host, key_dir, tokens, seen_fps)
    all_keys.extend(jwks_keys)

    # Method 4: Mathematical recovery from signatures
    recovered_keys = _try_recover_from_signatures(tokens, key_dir, seen_fps)
    all_keys.extend(recovered_keys)

    # Save metadata for every key
    for key in all_keys:
        _save_key_metadata(key, key_dir)

    # Sort: verified non-TLS first, then unverified non-TLS, then TLS
    all_keys.sort(key=lambda k: (k.is_tls, not k.verified))

    if all_keys:
        verified_count = sum(1 for k in all_keys if k.verified)
        tls_count = sum(1 for k in all_keys if k.is_tls)
        logger.info(
            f"Discovered {len(all_keys)} unique RSA public key(s) for {host} "
            f"({verified_count} verified, {tls_count} from TLS): "
            + ", ".join(f"{k.source} [{'VERIFIED' if k.verified else 'UNVERIFIED'}]" for k in all_keys)
        )
    else:
        logger.info(f"Could not discover any public key for {host}")

    return all_keys


def discover_target_public_key(
    host: str, tokens: List[str], key_dir: str
) -> Optional[str]:
    """Legacy API: return the first discovered key, or None."""
    keys = discover_all_public_keys(host, tokens, key_dir)
    return keys[0].pem_path if keys else None
