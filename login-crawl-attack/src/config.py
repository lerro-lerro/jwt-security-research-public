#!/usr/bin/env python3
"""
config.py - shared configuration values for Playwright JWT crawler/attacker.

Host and task_id are now passed via command-line arguments.
No longer uses START_URL.
"""

import os

HEADLESS    = True           # run in headless mode (no display needed)
TIMEOUT_MS  = 60000
CRAWL_STEPS = 25             # how many smart-crawl steps (increased for better personal info discovery)

DATA_DIR = "data"

# These will be set dynamically based on the landscape analysis task_id
# and hosts discovered by sso-monitor
TARGET_HOST = None
BASE_DOMAIN = None
HOST_DATA_DIR = None


def set_host(host: str) -> None:
    """
    Set the target host and initialize host-specific directories.
    
    Args:
        host: The target host (e.g., 'www.example.com')
    """
    global TARGET_HOST, BASE_DOMAIN, HOST_DATA_DIR
    
    TARGET_HOST = host
    TARGET_HOST_PARTS = host.split(".")
    if len(TARGET_HOST_PARTS) >= 2:
        BASE_DOMAIN = ".".join(TARGET_HOST_PARTS[-2:])
    else:
        BASE_DOMAIN = host
    
    # Per-host data directory: data/<host>/
    # Example: data/www_example_com/
    HOST_DATA_DIR = os.path.join(DATA_DIR, host.replace(".", "_"))
    os.makedirs(HOST_DATA_DIR, exist_ok=True)


def get_host_data_files():
    """
    Get paths to host-specific data files.
    HOST_DATA_DIR must be set via set_host() first.
    """
    if HOST_DATA_DIR is None:
        raise RuntimeError("HOST_DATA_DIR not set. Call set_host() first.")
    
    return {
        "found_reqs": os.path.join(HOST_DATA_DIR, "found_jwts_requests.json"),
        "results": os.path.join(HOST_DATA_DIR, "jwt_attack_results.json"),
        "attacks_csv": os.path.join(HOST_DATA_DIR, "attacks.csv"),
        "jwt_har": os.path.join(HOST_DATA_DIR, "jwt_requests.har"),
        "found_resp": os.path.join(HOST_DATA_DIR, "found_jwts_responses.json"),
        "log": os.path.join(HOST_DATA_DIR, "execution.log"),
    }


def is_allowed_host(host: str) -> bool:
    """
    Strict domain validation: only allow the base domain and its subdomains.
    
    Examples:
      TARGET_HOST = "example.com"
      BASE_DOMAIN = "example.com"
      
      "example.com" → True (exact match)
      "www.example.com" → True (subdomain)
      "api.example.com" → True (subdomain)
      "foo.bar.example.com" → True (nested subdomain)
      "other.com" → False (different domain)
      "exampleX.com" → False (not a suffix match)
      "notexample.com" → False (contains "example" but not a real subdomain)
    """
    if not host or TARGET_HOST is None or BASE_DOMAIN is None:
        return False

    host = host.split(":")[0]  # strip port if present
    host_lower = host.lower()
    base_domain_lower = BASE_DOMAIN.lower()
    
    # Exact match
    if host_lower == base_domain_lower:
        return True
    
    # Subdomain match: must end with ".base_domain"
    # This prevents "notexample.com" from matching "example.com"
    if host_lower.endswith("." + base_domain_lower):
        return True
    
    return False
