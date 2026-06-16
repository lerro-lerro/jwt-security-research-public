#!/usr/bin/env bash
# Generate the RSA/EC keys the vulnerable services mount at /keys (read-only).
#   RSA: the gateway signs RS256 tokens with the private key; services verify with the public key.
#   EC : the psychic-signature (Java) service verifies ECDSA tokens with the public key.
# Keys are gitignored and never committed — run this once before `docker compose up`.
set -euo pipefail

KEYS_DIR="$(cd "$(dirname "$0")" && pwd)/keys"
mkdir -p "$KEYS_DIR"

# RSA 2048 key pair
openssl genrsa -out "$KEYS_DIR/rsa_private.pem" 2048
openssl rsa -in "$KEYS_DIR/rsa_private.pem" -pubout -out "$KEYS_DIR/rsa_public.pem"

# EC P-256 key pair (only the public key is consumed, by svc-psychic-sig)
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS_DIR/ec_private.pem"
openssl ec -in "$KEYS_DIR/ec_private.pem" -pubout -out "$KEYS_DIR/ec_public.pem"

echo "Keys written to $KEYS_DIR"
