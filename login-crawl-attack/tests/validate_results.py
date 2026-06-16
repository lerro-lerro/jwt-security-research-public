#!/usr/bin/env python3
"""
validate_results.py - Validate e2e test results from the JWT crawler/attack tool.

Checks that:
  - The crawler completed successfully (.completed sentinel)
  - JWTs were captured
  - Each vulnerable endpoint was successfully exploited
  - The secure control endpoint rejected all attacks

Usage:
    python3 tests/validate_results.py tests/data_e2e
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# config.py uses host.replace(".", "_") → "vuln-nginx:5000" (colon preserved)
# _host_underscored() uses replace(".", "_").replace(":", "_") → "vuln-nginx_5000"
# Results go to the config.py path; .completed sentinel goes to the underscored path.
HOST_DIR_NAME = "vuln-nginx:5000"
HOST_DIR_NAME_ALT = "vuln-nginx_5000"  # sentinel directory

# Mapping: API path → attack mode(s) that should succeed (status 200)
VULNERABLE_ENDPOINTS = {
    "/api/v1/alg-none":     ["alg_none"],
    "/api/v1/null-sig":     ["null_signature"],
    "/api/v1/blank-pw":     ["blank_password"],
    "/api/v1/psychic-sig":  ["psychic_signature"],
    "/api/v1/jku-spoof":    ["jwks_spoof"],
    "/api/v1/jwk-inject":   ["inline_jwks"],
}

# The secure endpoint should reject ALL attack variants
SECURE_ENDPOINT = "/api/v1/secure"


class ValidationResult:
    def __init__(self):
        self.passed: List[str] = []
        self.failed: List[str] = []
        self.warnings: List[str] = []

    def ok(self, msg: str):
        self.passed.append(msg)

    def fail(self, msg: str):
        self.failed.append(msg)

    def warn(self, msg: str):
        self.warnings.append(msg)

    def print_report(self):
        print("\n" + "=" * 60)
        print("E2E TEST RESULTS")
        print("=" * 60)

        if self.passed:
            print(f"\nPASSED ({len(self.passed)}):")
            for msg in self.passed:
                print(f"  [PASS] {msg}")

        if self.warnings:
            print(f"\nWARNINGS ({len(self.warnings)}):")
            for msg in self.warnings:
                print(f"  [WARN] {msg}")

        if self.failed:
            print(f"\nFAILED ({len(self.failed)}):")
            for msg in self.failed:
                print(f"  [FAIL] {msg}")

        print("\n" + "-" * 60)
        total = len(self.passed) + len(self.failed)
        if self.failed:
            print(f"RESULT: {len(self.failed)}/{total} checks FAILED")
        else:
            print(f"RESULT: All {total} checks PASSED")
        print("-" * 60 + "\n")

    @property
    def success(self) -> bool:
        return len(self.failed) == 0


def find_host_dir(data_dir: str) -> Optional[Path]:
    """Find the host data directory, trying known patterns."""
    candidates = [
        Path(data_dir) / HOST_DIR_NAME,
        # Fallback: colon might be replaced differently
        Path(data_dir) / HOST_DIR_NAME.replace(":", "_"),
    ]
    for p in candidates:
        if p.is_dir():
            return p

    # Last resort: find any directory in data_dir
    data_path = Path(data_dir)
    if data_path.is_dir():
        subdirs = [d for d in data_path.iterdir() if d.is_dir()]
        if len(subdirs) == 1:
            return subdirs[0]

    return None


def get_replays_by_path(results: Dict[str, Any]) -> Dict[str, List[Dict]]:
    """Group all captures by their request path."""
    by_path: Dict[str, List[Dict]] = {}
    for capture in results.get("captures", []):
        req = capture.get("request", {})
        path = req.get("path", "")
        if path not in by_path:
            by_path[path] = []
        by_path[path].append(capture)
    return by_path


def check_replay_status(replays: List[Dict], label_prefix: str) -> Optional[int]:
    """Find the first replay matching label_prefix and return its status code."""
    for r in replays:
        label = r.get("label", "")
        if label.startswith(label_prefix):
            return r.get("status_code")
    return None


def check_any_attack_succeeded(replays: List[Dict], mode_names: List[str]) -> bool:
    """Check if any replay for the given attack modes got a 200 response."""
    for r in replays:
        label = r.get("label", "")
        status = r.get("status_code")
        if status == 200:
            for mode in mode_names:
                if label.startswith(mode):
                    return True
    return False


def check_all_attacks_rejected(replays: List[Dict]) -> bool:
    """Check that all non-ORIGINAL, non-WITHOUT_JWT replays were rejected (not 200)."""
    for r in replays:
        label = r.get("label", "")
        if label in ("ORIGINAL", "WITHOUT_JWT"):
            continue
        if r.get("status_code") == 200:
            return False
    return True


def validate(data_dir: str) -> ValidationResult:
    vr = ValidationResult()

    # --- Find host directory ---
    host_dir = find_host_dir(data_dir)
    if host_dir is None:
        vr.fail(f"Host data directory not found in {data_dir}")
        return vr
    vr.ok(f"Host data directory found: {host_dir.name}")

    # --- Check .completed sentinel ---
    # Note: sentinel is written to _host_underscored() path which differs from
    # config.py's HOST_DATA_DIR when host contains colons (e.g. "vuln-nginx:5000")
    completed = host_dir / ".completed"
    alt_sentinel_dir = Path(data_dir) / HOST_DIR_NAME_ALT
    completed_alt = alt_sentinel_dir / ".completed"
    if completed.exists() or completed_alt.exists():
        vr.ok("Crawler completed successfully (.completed sentinel exists)")
    else:
        vr.fail("Crawler did NOT complete (.completed sentinel missing)")

    # --- Check results file ---
    results_file = host_dir / "jwt_attack_results.json"
    if not results_file.exists():
        vr.fail("jwt_attack_results.json not found")
        return vr

    with open(results_file, "r") as f:
        results = json.load(f)

    captures = results.get("captures", [])
    tokens = results.get("tokens", [])

    if not tokens:
        vr.fail("No JWT tokens were captured")
        return vr
    vr.ok(f"Captured {len(tokens)} JWT token(s)")

    if not captures:
        vr.fail("No captures (JWT-bearing requests) recorded")
        return vr
    vr.ok(f"Recorded {len(captures)} capture(s) across API endpoints")

    # --- Group captures by request path ---
    by_path = get_replays_by_path(results)
    discovered_paths = set(by_path.keys())

    # --- Check ORIGINAL and WITHOUT_JWT controls for each capture ---
    for capture in captures:
        path = capture.get("request", {}).get("path", "unknown")
        replays = capture.get("replays", [])

        orig_status = check_replay_status(replays, "ORIGINAL")
        if orig_status == 200:
            pass  # Will count at endpoint level
        elif orig_status is not None:
            vr.warn(f"{path}: ORIGINAL replay got {orig_status} (expected 200)")

        nojwt_status = check_replay_status(replays, "WITHOUT_JWT")
        if nojwt_status and nojwt_status != 401:
            vr.warn(f"{path}: WITHOUT_JWT replay got {nojwt_status} (expected 401)")

    # --- Check each vulnerable endpoint ---
    for api_path, expected_modes in VULNERABLE_ENDPOINTS.items():
        if api_path not in discovered_paths:
            vr.fail(f"{api_path}: endpoint NOT discovered by crawler")
            continue

        # Check across all captures for this path
        any_exploit_succeeded = False
        for capture in by_path[api_path]:
            replays = capture.get("replays", [])
            if check_any_attack_succeeded(replays, expected_modes):
                any_exploit_succeeded = True
                break

        if any_exploit_succeeded:
            vr.ok(f"{api_path}: vulnerability exploited successfully ({', '.join(expected_modes)})")
        else:
            vr.fail(f"{api_path}: attack modes {expected_modes} did NOT get 200 -- exploit failed")

    # --- Check secure endpoint rejects all attacks ---
    if SECURE_ENDPOINT not in discovered_paths:
        vr.fail(f"{SECURE_ENDPOINT}: endpoint NOT discovered by crawler")
    else:
        all_rejected = True
        for capture in by_path[SECURE_ENDPOINT]:
            replays = capture.get("replays", [])
            if not check_all_attacks_rejected(replays):
                all_rejected = False
                break

        if all_rejected:
            vr.ok(f"{SECURE_ENDPOINT}: correctly rejected all attack variants")
        else:
            vr.fail(f"{SECURE_ENDPOINT}: accepted an attack variant (should reject all)")

    # --- Check found_jwts_requests.json ---
    found_reqs = host_dir / "found_jwts_requests.json"
    if found_reqs.exists():
        vr.ok("found_jwts_requests.json exists")
    else:
        vr.warn("found_jwts_requests.json not found (non-critical)")

    # --- Check execution log ---
    exec_log = host_dir / "execution.log"
    if exec_log.exists():
        vr.ok("execution.log exists")
    else:
        vr.warn("execution.log not found (non-critical)")

    return vr


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <data_dir>")
        print(f"  e.g.: {sys.argv[0]} tests/data_e2e")
        sys.exit(2)

    data_dir = sys.argv[1]
    if not os.path.isdir(data_dir):
        print(f"ERROR: {data_dir} is not a directory")
        sys.exit(2)

    vr = validate(data_dir)
    vr.print_report()
    sys.exit(0 if vr.success else 1)


if __name__ == "__main__":
    main()
