#!/usr/bin/env python3
"""
jwt_utils.py - helpers for finding and decoding JWTs.
"""

import re
import json
import base64
from typing import Dict, Any, List, Optional

# Fairly strict JWT-looking regex
CRAWL_JWT_REGEX = re.compile(
    r'(?<![A-Za-z0-9_.-])'
    r'(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})'
    r'(?![A-Za-z0-9_.-])'
)


def b64url_decode(data: str) -> bytes:
    """Base64url decode with proper padding."""
    data = data.strip()
    padding = (4 - len(data) % 4) % 4
    data += "=" * padding
    return base64.urlsafe_b64decode(data.encode("ascii"))


def decode_jwt_payload(token: str) -> Optional[Dict[str, Any]]:
    """
    Decode the JWT payload (middle part) and return JSON dict if possible,
    otherwise None.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        raw = b64url_decode(payload_b64)
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None


def find_jwts_in_text(text: str) -> List[str]:
    if not isinstance(text, str):
        return []
    return [m.group(0) for m in CRAWL_JWT_REGEX.finditer(text)]


def find_jwts_in_request(url: str, headers: Dict[str, str], body: str) -> List[Dict[str, Any]]:
    """
    Extract all unique JWT-looking strings from URL, headers, body, and cookies.
    Returns deduplicated list preserving first-seen order.

    Each element is a dict with:
      - token:    the raw JWT string
      - location: "parameter", "header", "cookie", "body", or "url"
      - name:     query-param name, header name, cookie name, or None
    """
    from urllib.parse import urlparse, parse_qs

    seen: set = set()
    results: List[Dict[str, Any]] = []

    def _add(tok: str, location: str, name: Optional[str] = None) -> None:
        if tok not in seen:
            seen.add(tok)
            results.append({"token": tok, "location": location, "name": name})

    # Search URL query parameters individually
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    param_tokens: set = set()
    for param_name, values in params.items():
        for val in values:
            for tok in find_jwts_in_text(val):
                _add(tok, "parameter", param_name)
                param_tokens.add(tok)

    # Search full URL for JWTs not already found in query params (e.g. in the path)
    for tok in find_jwts_in_text(url):
        if tok not in param_tokens:
            _add(tok, "url", None)

    # Special handling for Cookie header: split by semicolon and search each cookie value
    cookie_header = headers.get('cookie') or headers.get('Cookie') or ""
    cookie_tokens: set = set()
    if cookie_header:
        cookie_parts = [c.strip() for c in cookie_header.split(';')]
        for cookie_part in cookie_parts:
            if '=' in cookie_part:
                cookie_name, cookie_value = cookie_part.split('=', 1)
                for tok in find_jwts_in_text(cookie_value):
                    _add(tok, "cookie", cookie_name.strip())
                    cookie_tokens.add(tok)

    # Search all header values (skip Cookie since we handled it above)
    for hdr_name, hdr_value in headers.items():
        if hdr_name.lower() == 'cookie':
            continue
        for tok in find_jwts_in_text(hdr_value):
            _add(tok, "header", hdr_name)

    # Search body
    for tok in find_jwts_in_text(body or ""):
        _add(tok, "body", None)

    return results


def find_jwts_in_response(headers: Dict[str, str], body: str) -> List[Dict[str, Any]]:
    """
    Extract all unique JWT-looking strings from response headers and body.
    Returns deduplicated list preserving first-seen order.

    Each element is a dict with:
      - token:    the raw JWT string
      - location: "set-cookie", "header", or "body"
      - name:     header name, cookie name, or None
    """
    seen: set = set()
    results: List[Dict[str, Any]] = []

    def _add(tok: str, location: str, name: Optional[str] = None) -> None:
        if tok not in seen:
            seen.add(tok)
            results.append({"token": tok, "location": location, "name": name})

    # Special handling for Set-Cookie: Playwright merges multiple headers with \n
    set_cookie = headers.get("set-cookie") or ""
    if set_cookie:
        for cookie_line in set_cookie.split("\n"):
            # Take only the name=value part (before first ';')
            main_part = cookie_line.split(";", 1)[0].strip()
            if "=" in main_part:
                cookie_name, cookie_value = main_part.split("=", 1)
                for tok in find_jwts_in_text(cookie_value):
                    _add(tok, "set-cookie", cookie_name.strip())

    # Search all other response headers
    for hdr_name, hdr_value in headers.items():
        if hdr_name.lower() == "set-cookie":
            continue
        for tok in find_jwts_in_text(hdr_value):
            _add(tok, "header", hdr_name)

    # Search body
    for tok in find_jwts_in_text(body or ""):
        _add(tok, "body", None)

    return results
