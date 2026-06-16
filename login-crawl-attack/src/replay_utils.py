#!/usr/bin/env python3
"""
replay_utils.py - helpers for replaying captured JWT requests and exporting HAR.
"""

from http import HTTPStatus
from typing import Any, Dict, List, Tuple, Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from datetime import datetime, timezone
import logging

from config import is_allowed_host, BASE_DOMAIN

try:
    from playwright._impl._errors import TargetClosedError
except Exception:  # pragma: no cover - defensive import
    TargetClosedError = Exception  # type: ignore


def _get_logger() -> logging.Logger:
    """Get logger instance."""
    return logging.getLogger("jwt_crawler")


def normalize_url(url: str) -> str:
    if not url:
        return url
    url = url.strip()
    if url.startswith("blob:"):
        # strip first "blob:" prefix (Playwright sometimes uses it)
        return url[len("blob:") :]
    return url


def status_with_word(status_code: Optional[int]) -> Tuple[Optional[str], Optional[int]]:
    """
    Given an HTTP status code, return ("403 FORBIDDEN", 403) style tuple.
    If unknown/None, return (None, None).
    """
    if status_code is None:
        return None, None
    try:
        phrase = HTTPStatus(status_code).phrase  # e.g. "Forbidden"
        return f"{status_code} {phrase.upper().replace(' ', '_')}", status_code
    except ValueError:
        return f"{status_code} UNKNOWN", status_code


def _remove_jwt_source(
    url: str,
    headers: Dict[str, str],
    body: str,
    jwt_location: Dict[str, Any],
    orig_token: str,
) -> Tuple[str, Dict[str, str], str]:
    """
    Remove ONLY the JWT source from the request, based on jwt_location.

    - header:    remove that specific header entirely
    - cookie:    remove that specific cookie from Cookie header, keep others
    - parameter: remove that specific query param from URL, keep others
    - body/url:  replace the token with empty string
    """
    loc = jwt_location.get("location", "")
    name = jwt_location.get("name") or ""

    if loc == "header" and name:
        # Remove only the specific header that carried the JWT
        headers = {k: v for k, v in headers.items() if k.lower() != name.lower()}

    elif loc == "cookie" and name:
        # Remove only the specific cookie, keep all others in the Cookie header
        cookie_key = None
        for k in headers:
            if k.lower() == "cookie":
                cookie_key = k
                break
        if cookie_key is not None:
            cookie_val = headers[cookie_key]
            parts = [c.strip() for c in cookie_val.split(";")]
            kept: List[str] = []
            for part in parts:
                if "=" in part:
                    cname = part.split("=", 1)[0].strip()
                    if cname == name:
                        continue  # drop this cookie
                kept.append(part)
            if kept:
                headers[cookie_key] = "; ".join(kept)
            else:
                # All cookies removed — drop the header entirely
                del headers[cookie_key]

    elif loc == "parameter" and name:
        # Remove only the specific query parameter, keep others
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        filtered = [(k, v) for k, v in params if k != name]
        new_query = urlencode(filtered)
        url = urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, new_query, parsed.fragment,
        ))

    elif loc in ("body", "url"):
        # Simple replacement (token → empty string) already handled by caller,
        # but ensure it for body/url cases explicitly
        url = url.replace(orig_token, "")
        body = body.replace(orig_token, "")

    return url, headers, body


def replay_request(
    context,
    capture: Dict[str, Any],
    new_token: str,
    label: str,
    remove_jwt_source: bool = False,
) -> Dict[str, Any]:
    """
    Replay a captured request, replacing the original token with new_token
    everywhere in URL, headers, and body.

    Only replays requests to same base-domain (host or subdomains).

    Args:
        context: Playwright BrowserContext (for making API requests)
        capture: The captured request data
        new_token: The JWT token to use (original or mutated)
        label: Human-readable label for this replay attempt
        remove_jwt_source: If True, removes only the header/cookie/parameter
            that carried the JWT (based on capture["jwt_location"])
    """
    # context can be BrowserContext or Page - extract request API from either
    if hasattr(context, 'request'):
        api_request = context.request
    else:
        # Fallback: context might be a page, try to get context.context
        try:
            api_request = context.context.request
        except (AttributeError, Exception):
            _get_logger().error(f"Cannot access request API from context")
            return {
                "label": label,
                "token": new_token,
                "status": None,
                "status_code": None,
                "ok": None,
                "error": "Cannot access browser context for requests",
            }

    orig_token = capture["jwt"]
    url = (capture["url"] or "").replace(orig_token, new_token)
    url = normalize_url(url)

    method = (capture["method"] or "GET").upper()
    body = (capture.get("body") or "").replace(orig_token, new_token)

    parsed = urlparse(url)

    # Skip non-http(s) URLs (e.g. data:, about:)
    if parsed.scheme not in ("http", "https"):
        msg = f"unsupported scheme {parsed.scheme}"
        _get_logger().warning(f"Skipping replay for {label}: {msg} ({url})")
        return {
            "label": label,
            "token": new_token,
            "status": None,
            "status_code": None,
            "ok": None,
            "error": msg,
        }

    # Enforce same base-domain (host or subdomain)
    if not is_allowed_host(parsed.netloc):
        msg = f"different host {parsed.netloc}, expected base {BASE_DOMAIN}"
        _get_logger().warning(f"Skipping replay for {label}: {msg} ({url})")
        return {
            "label": label,
            "token": new_token,
            "status": None,
            "status_code": None,
            "ok": None,
            "error": msg,
        }

    headers: Dict[str, str] = {}
    for k, v in (capture.get("headers") or {}).items():
        if v is None:
            continue
        headers[k.lower()] = str(v).replace(orig_token, new_token)

    # Surgically remove only the JWT source (header/cookie/parameter)
    if remove_jwt_source:
        jwt_location = capture.get("jwt_location") or {}
        url, headers, body = _remove_jwt_source(
            url, headers, body, jwt_location, orig_token,
        )

    _get_logger().debug(f"{label}: {method} {url}")
    result: Dict[str, Any] = {
        "label": label,
        "token": new_token,
        "status": None,
        "status_code": None,
        "ok": None,
        "error": None,
        "response_body": None,
        "response_headers": None,
    }
    try:
        resp = api_request.fetch(
            url,
            method=method,
            headers=headers,
            data=body if method not in ("GET", "HEAD") and body else None,
        )
        # Capture status code - resp.status is always an int from Playwright
        raw_status = resp.status
        if raw_status is not None:
            try:
                status_int = int(raw_status)
                status_str, _ = status_with_word(status_int)
                result["status"] = status_str
                result["status_code"] = status_int
            except (ValueError, TypeError):
                # Fallback if status is somehow not convertible to int
                result["status"] = str(raw_status)
                result["status_code"] = None
        
        result["ok"] = resp.ok
        
        # Capture response body (as text, with size limit to avoid huge responses)
        try:
            body_text = resp.text()
            if body_text and isinstance(body_text, str):
                # Limit body size to 100KB to avoid memory issues
                if len(body_text) > 100_000:
                    result["response_body"] = body_text[:100_000] + "... [TRUNCATED]"
                else:
                    result["response_body"] = body_text
            else:
                result["response_body"] = None
        except Exception:
            result["response_body"] = None
        
        # Capture response headers
        try:
            result["response_headers"] = dict(resp.headers)
        except Exception:
            result["response_headers"] = None
        
        _get_logger().info(f"    -> status={result['status']} ok={resp.ok}")
    except TargetClosedError as e:
        result["error"] = f"target closed: {e}"
        _get_logger().error(f"{label} request failed: target closed ({e})")
        return result
    except Exception as e:
        result["error"] = str(e)
        _get_logger().error(f"{label} request failed: {e}")
    return result


def cap_to_har_entry(cap: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert a captured JWT-bearing request into a HAR 1.2 entry.

    Response/timings are synthetic; this is mainly for request replay/debugging.
    """
    url = cap["url"]
    method = cap["method"]
    headers = cap["headers"]
    body = cap.get("body") or ""

    parsed = urlparse(url)
    query_items = parse_qsl(parsed.query, keep_blank_values=True)

    # HAR request object
    req_obj: Dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],  # could parse Cookie header if you want
        "headers": [{"name": k, "value": v} for k, v in headers.items()],
        "queryString": [{"name": k, "value": v} for (k, v) in query_items],
        "headersSize": -1,
        "bodySize": len(body.encode("utf-8")) if body else 0,
    }
    if body:
        req_obj["postData"] = {
            "mimeType": headers.get("content-type", ""),
            "text": body,
        }

    entry: Dict[str, Any] = {
        "startedDateTime": datetime.now(timezone.utc).isoformat(),
        "time": 0,
        "request": req_obj,
        "response": {
            "status": 0,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [],
            "content": {"size": 0, "mimeType": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        },
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
        "comment": f"JWT: {cap['jwt']}",
    }
    return entry


def cap_to_har_entry_for_attack(
    capture: Dict[str, Any],
    replay: Dict[str, Any],
    remove_jwt_source: bool = False,
) -> Dict[str, Any]:
    """
    Build a HAR 1.2 entry for a *single* replayed attack request.

    - Request is based on the original capture, but with the mutated token
      (replay["token"]) substituted everywhere (URL, headers, body).
    - Response status/statusText are taken from replay["status_code"]
      (numeric) and HTTPStatus phrase, so tools consuming the HAR see
      the real HTTP response code.

    `capture` is the dict built in main.on_request().
    `replay` is the dict returned by replay_request().
    `remove_jwt_source` if True, removes only the header/cookie/parameter
        that carried the JWT (based on capture["jwt_location"]).
    """
    orig_token = capture.get("jwt", "")
    # Use None check instead of 'or' to allow empty string for WITHOUT_JWT case
    new_token = replay.get("token")
    if new_token is None:
        new_token = orig_token

    # --- Request side -----------------------------------------------------
    url = (capture.get("url") or "").replace(orig_token, new_token)
    url = normalize_url(url)
    method = (capture.get("method") or "GET").upper()
    body = (capture.get("body") or "").replace(orig_token, new_token)

    raw_headers = capture.get("headers") or {}
    headers: Dict[str, str] = {}
    for k, v in raw_headers.items():
        if v is None:
            continue
        headers[str(k)] = str(v).replace(orig_token, new_token)

    # Surgically remove only the JWT source (header/cookie/parameter)
    if remove_jwt_source:
        jwt_location = capture.get("jwt_location") or {}
        url, headers, body = _remove_jwt_source(
            url, headers, body, jwt_location, orig_token,
        )

    parsed = urlparse(url)
    query_items = parse_qsl(parsed.query, keep_blank_values=True)

    req_obj: Dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": [{"name": k, "value": v} for k, v in headers.items()],
        "queryString": [{"name": k, "value": v} for (k, v) in query_items],
        "headersSize": -1,
        "bodySize": len(body.encode("utf-8")) if body else 0,
    }
    if body:
        req_obj["postData"] = {
            "mimeType": headers.get("content-type", ""),
            "text": body,
        }

    # --- Response side ----------------------------------------------------
    status_code = replay.get("status_code")
    har_status = int(status_code) if isinstance(status_code, int) else 0

    # HAR spec wants a short textual reason here; reuse HTTPStatus if we can.
    if isinstance(status_code, int):
        try:
            reason = HTTPStatus(status_code).phrase  # e.g. "Unauthorized"
        except ValueError:
            reason = ""
    else:
        reason = ""

    # Response body and headers from replay
    response_body = replay.get("response_body") or ""
    response_headers = replay.get("response_headers") or {}
    
    # Determine content type from response headers
    content_type = ""
    for k, v in response_headers.items():
        if k.lower() == "content-type":
            content_type = v
            break

    # Calculate body size once (avoid double encoding)
    body_size = 0
    if response_body and isinstance(response_body, str):
        try:
            body_size = len(response_body.encode("utf-8"))
        except Exception:
            body_size = len(response_body)  # fallback to string length

    entry: Dict[str, Any] = {
        "startedDateTime": datetime.now(timezone.utc).isoformat(),
        "time": 0,
        "request": req_obj,
        "response": {
            "status": har_status,          # <- integer, not "403 FORBIDDEN"
            "statusText": reason,          # <- "Unauthorized", "Forbidden", ...
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": k, "value": v} for k, v in response_headers.items()],
            "content": {
                "size": body_size,
                "mimeType": content_type,
                "text": response_body if isinstance(response_body, str) else "",
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": body_size if body_size > 0 else -1,
        },
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
        "comment": (
            f"label={replay.get('label')}, "
            f"jwt_id={capture.get('jwt_id')}, "
            f"status={replay.get('status')}, "
            f"ok={replay.get('ok')}, "
            f"error={replay.get('error') or ''}"
        ),
    }
    return entry
