#!/usr/bin/env python3
"""
generate_jwt_keys.py

Ensures JWT keys exist in the jwt_tool config directory.
Keys are used by jwt_tool for signing/verification attacks.
Runs inside Docker container.
"""

import os
import json
import base64
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


def generate_rsa_keys(key_dir="/root/.jwt_tool"):
    """Generate RSA public/private key pair for JWT operations in container."""
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    
    private_key_path = key_dir / "jwttool_custom_private_RSA.pem"
    public_key_path = key_dir / "jwttool_custom_public_RSA.pem"
    
    # Skip if keys already exist
    if private_key_path.exists() and public_key_path.exists():
        print(f"[✓] RSA keys already exist in {key_dir}")
        return
    
    try:
        # Generate RSA key pair (2048-bit)
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        # Save private key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(private_key_path, "wb") as f:
            f.write(private_pem)
        
        # Save public key
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(public_key_path, "wb") as f:
            f.write(public_pem)
        
        print(f"[✓] Generated RSA keys in {key_dir}")
        
    except Exception as e:
        print(f"[!] Error generating RSA keys: {e}")


def generate_ec_keys(key_dir="/root/.jwt_tool"):
    """Generate EC public/private key pair for JWT operations."""
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    
    private_key_path = key_dir / "jwttool_custom_private_EC.pem"
    public_key_path = key_dir / "jwttool_custom_public_EC.pem"
    
    # Skip if keys already exist
    if private_key_path.exists() and public_key_path.exists():
        print(f"[✓] EC keys already exist in {key_dir}")
        return
    
    try:
        # Generate EC key pair (P-256 curve)
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        
        # Save private key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(private_key_path, "wb") as f:
            f.write(private_pem)
        
        # Save public key
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(public_key_path, "wb") as f:
            f.write(public_pem)
        
        print(f"[✓] Generated EC keys in {key_dir}")
        
    except Exception as e:
        print(f"[!] Error generating EC keys: {e}")


def _b64url(data: bytes) -> str:
    """Base64url-encode bytes without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_jwks(key_dir="/root/.jwt_tool"):
    """Build JWKS containing both RSA and EC public keys."""
    key_dir = Path(key_dir)
    jwks_path = key_dir / "jwttool_custom_jwks.json"
    rsa_pub_path = key_dir / "jwttool_custom_public_RSA.pem"
    ec_pub_path = key_dir / "jwttool_custom_public_EC.pem"

    keys = []

    # RSA JWK
    if rsa_pub_path.exists():
        try:
            rsa_key = serialization.load_pem_public_key(
                rsa_pub_path.read_bytes(), backend=default_backend()
            )
            pub_numbers = rsa_key.public_numbers()
            n_bytes = pub_numbers.n.to_bytes((pub_numbers.n.bit_length() + 7) // 8, byteorder="big")
            e_bytes = pub_numbers.e.to_bytes((pub_numbers.e.bit_length() + 7) // 8, byteorder="big")
            keys.append({
                "kty": "RSA",
                "kid": "jwt_tool",
                "use": "sig",
                "e": _b64url(e_bytes),
                "n": _b64url(n_bytes),
            })
        except Exception as e:
            print(f"[!] Error building RSA JWK: {e}")

    # EC JWK (P-256)
    if ec_pub_path.exists():
        try:
            ec_key = serialization.load_pem_public_key(
                ec_pub_path.read_bytes(), backend=default_backend()
            )
            pub_numbers = ec_key.public_numbers()
            x_bytes = pub_numbers.x.to_bytes(32, byteorder="big")
            y_bytes = pub_numbers.y.to_bytes(32, byteorder="big")
            keys.append({
                "kty": "EC",
                "kid": "jwt_tool_ec",
                "use": "sig",
                "crv": "P-256",
                "x": _b64url(x_bytes),
                "y": _b64url(y_bytes),
            })
        except Exception as e:
            print(f"[!] Error building EC JWK: {e}")

    if keys:
        jwks = {"keys": keys}
        with open(jwks_path, "w") as f:
            json.dump(jwks, f, indent=4)
        print(f"[✓] Generated JWKS with {len(keys)} key(s) at {jwks_path}")
    else:
        print(f"[!] No keys found to build JWKS")


if __name__ == "__main__":
    generate_rsa_keys()
    generate_ec_keys()
    generate_jwks()

