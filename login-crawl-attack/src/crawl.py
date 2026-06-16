#!/usr/bin/env python3
"""
crawl.py - Robust smart crawler for JWT token discovery.

Designed to work across a wide variety of websites:
- Traditional server-rendered sites (links in HTML)
- Single-Page Applications (SPAs) with client-side routing
- Sites with slow responses or partial loads
- Sites with broken HTML / malformed pages

ALL navigation uses Playwright page.goto() so the page.on('request') handler
in the main script intercepts every HTTP request and captures JWTs.

Strategy:
1. Extract links from rendered DOM (not raw HTML) -> works with SPAs
2. Discover API endpoints from XHR/fetch traffic passively
3. Probe common JWT-bearing paths even if not linked anywhere
4. Priority queue: highest-scoring (most likely to carry JWTs) first
5. Adaptive timeouts: fast for working pages, patient for slow ones
"""

import logging
import re
import time
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin, quote

from config import is_allowed_host

logger = logging.getLogger("jwt_crawler")

# ---------------------------------------------------------------------------
# Keyword scoring tables
# ---------------------------------------------------------------------------

# Paths very likely to trigger authenticated API calls / carry JWTs
PRIMARY_KEYWORDS = [
    "profile", "account", "settings", "preferences", "dashboard",
    "user", "users", "manage", "orders", "booking", "bookings",
    "history", "billing", "payments", "payment", "personal",
    "identity", "notifications", "inbox", "messages", "activity",
    "subscription", "subscriptions", "membership", "plan",
    "wallet", "cart", "checkout", "wishlist", "favorites",
    "addresses", "address",
]

# Paths moderately likely to carry JWTs
SECONDARY_KEYWORDS = [
    "me", "my", "admin", "secure", "auth", "oauth", "oauth2",
    "api", "graphql", "gql", "v1", "v2", "v3", "rest",
    "protected", "private", "confidential", "internal",
    "token", "session", "callback", "redirect", "sso",
    "verify", "validate", "introspect", "refresh",
    "config", "configuration", "data", "info", "status",
    "feed", "stream", "events", "webhook",
]

# Paths to penalise (unlikely to carry JWTs / dangerous to visit)
NEGATIVE_KEYWORDS = [
    "logout", "signout", "sign-out", "log-out",        # dangerous: kills session
    "delete", "remove", "deactivate", "close-account",  # destructive
    "signup", "sign-up", "register", "create-account",   # creates new state
    "forgot", "reset-password", "reset",                 # password flow
    "static", "assets", "cdn", "images", "img",         # static resources
    "public", "press", "about", "careers", "jobs",       # corporate pages
    "blog", "news", "article", "post",                   # content pages
    "help", "faq", "support", "contact", "terms",        # info pages
    "privacy", "legal", "cookie", "cookies",             # legal pages
    "share", "embed", "widget",                          # embeds
]

# Language/locale path prefixes to filter out (they duplicate content, no JWT value)
_LOCALE_PREFIX_RE = re.compile(r'^/(?:zh|de|fr|es|it|ja|ko|pt|ru|nl|pl|sv|da|fi|nb|cs|tr|ar|th|vi|id|ms|uk|el|he|hi|hu|ro|sk|bg|ca|hr|lt|lv|sl|sr|et|br|mx|cn|tw|hk|in|cl|co|pe|se|dk|no|at|ch|be|ph|sg|my|za|ie|nz|il|kr|vn)(?:/|$)', re.IGNORECASE)

# Telemetry/analytics subdomains that should never be navigated to
_ANALYTICS_SUBDOMAINS = frozenset({
    "xp", "analytics", "tracking", "telemetry", "pixel",
    "beacon", "metrics", "stats", "collect", "log",
    "events", "segment", "amplitude", "mixpanel",
})

# Common paths to probe even if not linked (many sites hide these)
PROBE_PATHS = [
    "/api/me", "/api/user", "/api/profile", "/api/account",
    "/api/v1/me", "/api/v1/user", "/api/v1/profile",
    "/api/v2/me", "/api/v2/user", "/api/v2/profile",
    "/graphql",
    "/user/profile", "/user/settings", "/user/account",
    "/account", "/account/settings", "/account/profile",
    "/profile", "/settings", "/preferences",
    "/dashboard", "/dashboard/settings",
    "/my-account", "/myaccount", "/my/account",
    "/me", "/self",
]

# File extensions to skip
SKIP_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".gz", ".tar", ".rar",
    ".mp3", ".mp4", ".webm", ".ogg", ".avi", ".mov",
    ".xml", ".rss", ".atom",
})

# Schemes to skip
SKIP_SCHEMES = frozenset({"javascript", "mailto", "tel", "data", "blob", "ftp"})

# Adaptive timeout constants (ms)
TIMEOUT_FAST = 10_000      # pages that loaded quickly before
TIMEOUT_NORMAL = 20_000    # default
TIMEOUT_SLOW = 35_000      # after a timeout, be more patient


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score_url(url: str, link_text: str = "") -> int:
    """
    Score a URL for JWT-discovery potential.
    Higher = more likely to trigger authenticated requests carrying JWTs.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return -100

    path = (parsed.path or "/").lower()
    query = (parsed.query or "").lower()
    fragment = (parsed.fragment or "").lower()
    lt = (link_text or "").lower()

    score = 0

    # --- keyword matching (path is most important) ---
    for kw in PRIMARY_KEYWORDS:
        if kw in path:
            score += 15
        if kw in lt:
            score += 5

    for kw in SECONDARY_KEYWORDS:
        if kw in path:
            score += 8
        if kw in lt:
            score += 3

    for kw in NEGATIVE_KEYWORDS:
        if kw in path:
            score -= 25
        if kw in lt:
            score -= 12

    # --- locale prefix penalty ---
    if _LOCALE_PREFIX_RE.match(path):
        score -= 30  # heavily penalise translated versions of the same page

    # --- structural signals ---
    if query:
        score += 3
    if re.search(r'(id|user|account|profile|token)=', query):
        score += 10

    # UUID in path -> likely a resource endpoint
    if re.search(r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', path):
        score += 12
    elif re.search(r'/\d{2,}/?$', path):
        score += 8

    # Path depth: sweet spot is 2-4 segments
    depth = path.strip("/").count("/") + 1 if path.strip("/") else 0
    if depth == 0:
        score -= 8
    elif 2 <= depth <= 4:
        score += depth * 2
    elif depth > 4:
        score += 6

    # SPA hash-based routes (e.g. /#/profile)
    if fragment and any(kw in fragment for kw in PRIMARY_KEYWORDS + SECONDARY_KEYWORDS):
        score += 10

    return score


# ---------------------------------------------------------------------------
# Deep URL extraction from page content
# ---------------------------------------------------------------------------

def _extract_urls_from_page_content(page, base_url: str) -> List[dict]:
    """
    Extract URLs embedded in page content beyond just <a href> tags.
    Mines: inline <script>, <form action>, <iframe src>, <meta> refresh,
    data-* attributes, <button> formaction, and URL-like strings in JS code.
    Returns list of {href, text} dicts.
    """
    found: list = []

    try:
        extra_links = page.evaluate(r"""() => {
            const results = [];
            const seen = new Set();
            function add(href, label) {
                if (href && !seen.has(href)) {
                    seen.add(href);
                    results.push({href: href, text: label});
                }
            }

            // 1. <form action="...">
            document.querySelectorAll('form[action]').forEach(f => {
                add(f.action, '[form] ' + (f.method || 'GET').toUpperCase());
            });

            // 2. <iframe src>, <embed src>, <object data>
            document.querySelectorAll('iframe[src], embed[src], object[data]').forEach(el => {
                add(el.src || el.getAttribute('data'), '[embed]');
            });

            // 3. <meta http-equiv="refresh" content="...;URL=...">
            document.querySelectorAll('meta[http-equiv="refresh"]').forEach(m => {
                const match = (m.content || '').match(/url=(.+)/i);
                if (match) add(match[1].trim(), '[meta-refresh]');
            });

            // 4. <button formaction>, <input formaction>
            document.querySelectorAll('[formaction]').forEach(el => {
                add(el.formAction, '[formaction]');
            });

            // 5. data-url, data-api, data-endpoint, data-src, data-action attributes
            const dataAttrs = ['data-url','data-api','data-endpoint','data-src','data-action','data-link'];
            document.querySelectorAll(dataAttrs.map(a => '[' + a + ']').join(',')).forEach(el => {
                dataAttrs.forEach(attr => {
                    const v = el.getAttribute(attr);
                    if (v && (v.startsWith('/') || v.startsWith('http'))) {
                        add(v, '[' + attr + ']');
                    }
                });
            });

            // 6. URLs in inline <script> tags (not external bundles)
            document.querySelectorAll('script:not([src])').forEach(s => {
                const code = s.textContent || '';
                if (code.length > 5000000) return;
                // Absolute URLs in string literals
                const urlRe = /["'](https?:\/\/[^"'\s<>{}|\\^`]{8,300})["']/g;
                let m;
                while ((m = urlRe.exec(code)) !== null) {
                    add(m[1], '[inline-js]');
                }
                // Relative API-like paths in string literals
                const pathRe = /["'](\/(?:api|graphql|gql|v[0-9]+|rest|auth|oauth|user|account|me|profile|settings|dashboard|token|session)[A-Za-z0-9/_\-\.]{0,200})["']/g;
                while ((m = pathRe.exec(code)) !== null) {
                    add(m[1], '[inline-js-path]');
                }
            });

            // 7. URLs inside <script type="application/json"> or ld+json
            document.querySelectorAll('script[type*="json"]').forEach(s => {
                const code = s.textContent || '';
                if (code.length > 2000000) return;
                const urlRe = /["'](https?:\/\/[^"'\s<>{}|\\^`]{8,300})["']/g;
                let m;
                while ((m = urlRe.exec(code)) !== null) {
                    add(m[1], '[json-script]');
                }
                const pathRe = /["'](\/(?:api|graphql|gql|v[0-9]+|rest|auth|oauth|user|account|me|profile|settings|dashboard|token|session)[A-Za-z0-9/_\-\.]{0,200})["']/g;
                while ((m = pathRe.exec(code)) !== null) {
                    add(m[1], '[json-script-path]');
                }
            });

            return results;
        }""")
        if extra_links:
            found.extend(extra_links)
    except Exception as e:
        logger.debug(f"Deep URL extraction from DOM failed: {e}")

    # Note JS bundle <script src> URLs that look like config/API endpoints
    try:
        script_srcs = page.evaluate("""() => {
            return Array.from(document.querySelectorAll('script[src]'))
                .map(s => s.src)
                .filter(src => src && !src.includes('analytics') && !src.includes('gtm')
                             && !src.includes('gtag') && !src.includes('facebook')
                             && !src.includes('twitter') && !src.includes('linkedin'));
        }""")
        for src in (script_srcs or []):
            path = src.lower()
            if any(kw in path for kw in ["config", "settings", "env", "api", "init"]):
                found.append({"href": src, "text": "[js-config-bundle]"})
    except Exception as e:
        logger.debug(f"Script src extraction failed: {e}")

    return found


# ---------------------------------------------------------------------------
# Link extraction
# ---------------------------------------------------------------------------

def _extract_links_from_dom(page, visited_urls: Set[str]) -> List[Tuple[str, int, str]]:
    """
    Extract links from the *rendered* DOM using Playwright.
    Works for SPAs where links are injected by JavaScript.
    Falls back to raw HTML parsing if JS evaluation fails.
    """
    candidates: List[Tuple[str, int, str]] = []
    seen_urls: Set[str] = set()
    current_url = page.url

    # --- Strategy 1: JS-based extraction (works for SPAs) ---
    raw_links = []
    try:
        raw_links = page.evaluate("""() => {
            const results = [];
            document.querySelectorAll('a[href]').forEach(a => {
                results.push({href: a.href, text: (a.textContent || '').trim().substring(0, 80)});
            });
            document.querySelectorAll('[onclick]').forEach(el => {
                const onclick = el.getAttribute('onclick') || '';
                const match = onclick.match(/(?:window\\.)?(?:location|href)\\s*=\\s*['"]([^'"]+)['"]/);
                if (match) {
                    results.push({href: match[1], text: (el.textContent || '').trim().substring(0, 80)});
                }
            });
            document.querySelectorAll('[data-href]').forEach(el => {
                results.push({href: el.getAttribute('data-href'), text: (el.textContent || '').trim().substring(0, 80)});
            });
            return results;
        }""")
    except Exception as e:
        logger.debug(f"JS link extraction failed: {e}, falling back to HTML parsing")

    # --- Strategy 2: HTML parsing fallback ---
    if not raw_links:
        try:
            from bs4 import BeautifulSoup
            html = page.content()
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a.get("href", "").strip()
                text = a.get_text(strip=True)[:80]
                if href:
                    raw_links.append({"href": href, "text": text})
        except Exception as e:
            logger.debug(f"HTML fallback also failed: {e}")

    # --- Strategy 3: Deep content extraction (forms, scripts, embeds, etc.) ---
    try:
        deep_links = _extract_urls_from_page_content(page, current_url)
        if deep_links:
            raw_links.extend(deep_links)
            logger.debug(f"  Deep extraction found {len(deep_links)} additional URL sources")
    except Exception as e:
        logger.debug(f"Deep content extraction failed: {e}")

    # --- Filter and score ---
    for item in raw_links:
        href = item.get("href", "")
        text = item.get("text", "")
        if not href:
            continue

        try:
            absolute = urljoin(current_url, href)
            parsed = urlparse(absolute)

            if parsed.scheme in SKIP_SCHEMES or parsed.scheme not in ("http", "https"):
                continue

            host = parsed.netloc.split(":")[0] if parsed.netloc else ""
            if not host or not is_allowed_host(host):
                continue

            path_lower = parsed.path.lower()
            if any(path_lower.endswith(ext) for ext in SKIP_EXTENSIONS):
                continue

            if any(x in path_lower for x in ["logout", "signout", "sign-out", "log-out",
                                               "delete-account", "deactivate", "close-account"]):
                continue

            normalised = parsed._replace(fragment="").geturl().rstrip("/")
            if not normalised:
                normalised = parsed.scheme + "://" + parsed.netloc + "/"

            if normalised in visited_urls or normalised in seen_urls:
                continue
            seen_urls.add(normalised)

            s = score_url(absolute, text)
            candidates.append((normalised, s, text))

        except Exception:
            continue

    return candidates


def _build_probe_urls(base_url: str, visited_urls: Set[str]) -> List[Tuple[str, int, str]]:
    """
    Generate probe URLs for common JWT-bearing paths that might not be linked.
    """
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    probes = []
    for path in PROBE_PATHS:
        url = base + path
        normalised = url.rstrip("/")
        if normalised not in visited_urls:
            s = score_url(url)
            probes.append((normalised, s, f"[probe] {path}"))
    return probes


# ---------------------------------------------------------------------------
# API endpoint discovery from network traffic
# ---------------------------------------------------------------------------

class NetworkObserver:
    """
    Passively collect API endpoints from XHR/fetch requests observed during crawling.
    These URLs are added to the crawl frontier since they often carry JWTs.
    """

    def __init__(self):
        self.api_urls: Set[str] = set()
        self._attached = False

    def attach(self, page) -> None:
        """Register a response listener on the page."""
        if self._attached:
            return
        self._attached = True

        def _on_response(response):
            try:
                url = response.url
                parsed = urlparse(url)
                host = parsed.netloc.split(":")[0] if parsed.netloc else ""
                if not host or not is_allowed_host(host):
                    return
                content_type = ""
                try:
                    headers = response.headers
                    content_type = headers.get("content-type", "") if headers else ""
                except Exception:
                    pass
                if "json" in content_type or "graphql" in content_type or "/api/" in parsed.path:
                    # Skip analytics/telemetry subdomains — they never carry useful JWTs
                    first_label = host.split(".")[0] if "." in host else ""
                    if first_label in _ANALYTICS_SUBDOMAINS:
                        return
                    normalised = parsed._replace(fragment="").geturl().rstrip("/")
                    self.api_urls.add(normalised)
            except Exception:
                pass

        try:
            page.on("response", _on_response)
        except Exception:
            pass

    def get_new_urls(self, visited: Set[str], current_host: str = "") -> List[Tuple[str, int, str]]:
        """Return discovered API URLs not yet visited, scored.
        
        If current_host is provided, only return URLs on that same host.
        This prevents cross-origin API endpoints (e.g. api.example.com) from
        being navigated while crawling www.example.com.
        """
        results = []
        for url in list(self.api_urls):
            normalised = url.rstrip("/")
            if normalised in visited:
                continue
            # Filter: only return same-host URLs to avoid navigating
            # to API-only subdomains that don't serve HTML
            if current_host:
                url_host = urlparse(normalised).netloc.split(":")[0]
                if url_host != current_host:
                    continue
            s = score_url(url) + 5  # bonus: real API endpoint
            results.append((normalised, s, "[api-observed]"))
        return results


# ---------------------------------------------------------------------------
# Priority queue with dedup
# ---------------------------------------------------------------------------

class CrawlFrontier:
    """
    Priority-based crawl frontier.
    Stores (score, url, label) tuples, pops highest score first.
    Deduplicates by normalised URL.
    Uses a max-heap (via negated scores) for O(log n) pop.
    """

    def __init__(self):
        import heapq as _heapq
        self._heapq = _heapq
        # Heap stores (-score, url, label) — negated score for max-heap behaviour
        self._heap: List[Tuple[int, str, str]] = []
        self._seen: Set[str] = set()

    def add(self, url: str, score: int, label: str = "") -> bool:
        """Add a URL. Returns True if it was new."""
        normalised = url.rstrip("/")
        if not normalised or normalised in self._seen:
            return False
        self._seen.add(normalised)
        self._heapq.heappush(self._heap, (-score, normalised, label))
        return True

    def add_many(self, items: List[Tuple[str, int, str]]) -> int:
        """Add multiple (url, score, label) tuples. Returns count of new items."""
        added = 0
        for url, score, label in items:
            if self.add(url, score, label):
                added += 1
        return added

    def pop_best(self) -> Optional[Tuple[int, str, str]]:
        """Remove and return the highest-scored entry, or None."""
        if not self._heap:
            return None
        neg_score, url, label = self._heapq.heappop(self._heap)
        return (-neg_score, url, label)

    def boost_scores(self, path_prefix: str, bonus: int) -> int:
        """Add *bonus* points to every queued URL whose path starts with *path_prefix*.

        Useful when a page under a prefix yielded interesting results (JWTs,
        200-status API responses, etc.) — sibling pages are likely valuable too.
        Returns the number of entries boosted.
        """
        boosted = 0
        updated: List[Tuple[int, str, str]] = []
        for neg_score, url, label in self._heap:
            url_path = urlparse(url).path or "/"
            if url_path.startswith(path_prefix) and path_prefix != "/":
                updated.append((neg_score - bonus, url, label))  # more negative = higher priority
                boosted += 1
            else:
                updated.append((neg_score, url, label))
        self._heap = updated
        self._heapq.heapify(self._heap)
        return boosted

    def mark_visited(self, url: str) -> None:
        """Prevent a URL from being added again."""
        self._seen.add(url.rstrip("/"))

    def __len__(self) -> int:
        return len(self._heap)

    def __bool__(self) -> bool:
        return bool(self._heap)


# ---------------------------------------------------------------------------
# Adaptive timeout tracker
# ---------------------------------------------------------------------------

class AdaptiveTimeout:
    """Track page load times and adapt the navigation timeout."""

    def __init__(self, default_ms: int = TIMEOUT_NORMAL):
        self.default_ms = default_ms
        self._times: List[float] = []
        self._timeout_count = 0
        self._error_count = 0

    def record_success(self, elapsed_sec: float) -> None:
        self._times.append(elapsed_sec)

    def record_timeout(self) -> None:
        self._timeout_count += 1

    def record_error(self) -> None:
        self._error_count += 1

    @property
    def current_timeout_ms(self) -> int:
        """Adapt timeout based on observed site behaviour."""
        if self._timeout_count >= 3:
            return TIMEOUT_SLOW
        if len(self._times) >= 3:
            avg = sum(self._times) / len(self._times)
            if avg < 2.0:
                return TIMEOUT_FAST
            elif avg > 8.0:
                return TIMEOUT_SLOW
        return self.default_ms


# ---------------------------------------------------------------------------
# Main crawl function
# ---------------------------------------------------------------------------

def smart_crawl(page, max_steps: int, timeout_ms: int = 20000) -> None:
    """
    Smart crawl using Playwright for all navigation.

    Every page.goto() triggers the page.on('request') handler registered by
    the main script, which captures JWTs from HTTP traffic.

    Features:
    1. Extracts links from rendered DOM (handles SPAs)
    2. Passively discovers API endpoints from network traffic
    3. Probes common JWT-bearing paths not linked anywhere
    4. Priority queue visits highest-value pages first
    5. Adaptive timeouts: fast for quick sites, patient for slow ones
    6. Resilient: handles timeouts, crashes, empty pages, broken HTML
    """
    # Set a default timeout for all page operations to prevent indefinite hangs
    try:
        page.set_default_timeout(30000)  # 30 seconds max for any operation
    except Exception:
        pass  # Some pages may already be in a bad state
    
    visited_urls: Set[str] = set()
    current_url = page.url
    visited_urls.add(current_url.rstrip("/"))

    frontier = CrawlFrontier()
    timeouts = AdaptiveTimeout(default_ms=timeout_ms)
    network = NetworkObserver()

    # Attach network observer to discover API endpoints passively
    network.attach(page)

    logger.info(f"Smart crawl starting from {current_url} (max {max_steps} steps)")

    # Mark start URL as visited in frontier
    frontier.mark_visited(current_url)

    # --- Phase 1: Extract links from current (already loaded) page ---
    initial_links = _extract_links_from_dom(page, visited_urls)
    added = frontier.add_many(initial_links)
    logger.info(f"Initial page: {added} links discovered")

    # --- Phase 2: Add probe paths ---
    probes = _build_probe_urls(current_url, visited_urls)
    probe_count = frontier.add_many(probes)
    logger.info(f"Added {probe_count} probe paths to frontier")

    if not frontier:
        logger.warning("No links or probes found - nothing to crawl")
        return

    # --- Phase 3: Crawl loop ---
    step = 0
    consecutive_failures = 0
    MAX_CONSECUTIVE_FAILURES = 12  # generous: redirecting sites aren't "down"

    while frontier and step < max_steps:
        if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
            logger.warning(
                f"Stopping: {consecutive_failures} consecutive failures - site may be down"
            )
            break

        entry = frontier.pop_best()
        if entry is None:
            break
        score, url, label = entry

        if url.rstrip("/") in visited_urls:
            continue

        visited_urls.add(url.rstrip("/"))
        step += 1
        current_timeout = timeouts.current_timeout_ms

        # Use shorter timeout for probe URLs (they often 404 quickly)
        is_probe = label.startswith("[probe]") if label else False
        if is_probe:
            current_timeout = min(current_timeout, 8000)

        path_display = urlparse(url).path or "/"
        logger.info(
            f"[Step {step}/{max_steps}] score={score:+d} timeout={current_timeout}ms -> {path_display}"
            + (f" ({label})" if label else "")
        )

        # --- Navigate ---
        nav_start = time.monotonic()
        nav_ok = False
        response_status = None

        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=current_timeout)

            nav_ok = True
            elapsed = time.monotonic() - nav_start
            timeouts.record_success(elapsed)
            consecutive_failures = 0

            if response:
                response_status = response.status
                logger.debug(f"  Status {response_status}, loaded in {elapsed:.1f}s")
            else:
                logger.debug(f"  No response object (loaded in {elapsed:.1f}s)")

        except TimeoutError:
            elapsed = time.monotonic() - nav_start
            timeouts.record_timeout()
            consecutive_failures += 1
            logger.debug(f"  Timeout after {elapsed:.1f}s for {path_display} — salvaging partial page")
            # Page may have partially loaded - stop it and salvage what we can
            try:
                page.evaluate("window.stop()")
                nav_ok = True  # still try to extract links from partial DOM
            except Exception:
                continue

        except Exception as e:
            err_msg = str(e)[:200]
            is_interrupted = "interrupted by another navigation" in err_msg.lower()
            is_net_error = "net::ERR_" in err_msg

            if is_interrupted:
                # Page redirected (e.g. /api/v1/user → error page or login).
                # NOT a real failure — the site is up, it just redirected us.
                logger.debug(f"  Navigation redirected: {err_msg}")
                # CRITICAL: Wait for the redirect to settle before next goto().
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=5000)
                except Exception:
                    try:
                        page.wait_for_load_state("commit", timeout=3000)
                    except Exception:
                        pass
                # The page landed somewhere — try to extract links from it
                try:
                    landed_url = page.url
                    if landed_url and not landed_url.startswith("chrome-error"):
                        landed_normalised = landed_url.rstrip("/")
                        if landed_normalised not in visited_urls:
                            visited_urls.add(landed_normalised)
                            logger.debug(f"  Landed on: {landed_url} — extracting links")
                            nav_ok = True  # allow link extraction below
                except Exception:
                    pass
            elif is_net_error:
                # Network-level error (invalid response, refused, etc.)
                # This is expected for probe URLs on sites that don't have those endpoints.
                logger.debug(f"  Network error (expected for probes): {err_msg}")
                consecutive_failures += 1
                timeouts.record_error()
            else:
                # Genuine navigation error
                timeouts.record_error()
                consecutive_failures += 1
                logger.warning(f"  Navigation error: {err_msg}")

            # Check if page is still usable
            try:
                _ = page.url
            except Exception:
                logger.error("  Page is no longer usable - stopping crawl")
                break
            continue

        if not nav_ok:
            continue

        # --- Brief wait for async XHR/fetch requests (JWT-bearing traffic) ---
        try:
            page.wait_for_timeout(800)
        except Exception:
            pass

        # --- Skip server error pages for link extraction ---
        if response_status and response_status >= 500:
            logger.debug(f"  Skipping link extraction (server error {response_status})")
            continue

        # --- Extract new links from this page ---
        try:
            new_links = _extract_links_from_dom(page, visited_urls)
            if new_links:
                new_added = frontier.add_many(new_links)
                if new_added:
                    logger.debug(f"  Discovered {new_added} new links (frontier: {len(frontier)})")
        except Exception as e:
            logger.debug(f"  Link extraction failed: {e}")

        # --- Check for API endpoints discovered by network observer ---
        actual_page_host = urlparse(page.url).netloc.split(":")[0]
        api_links = network.get_new_urls(visited_urls, current_host=actual_page_host)
        if api_links:
            api_added = frontier.add_many(api_links)
            if api_added:
                logger.debug(f"  Added {api_added} API endpoints from network traffic")

        # --- Boost sibling URLs when we get a successful response ---
        if response_status and 200 <= response_status < 400:
            visited_path = urlparse(url).path or "/"
            # Boost URLs sharing the same parent path (e.g. /api/v1/user → boost /api/v1/*)
            parent = "/".join(visited_path.rstrip("/").split("/")[:-1])
            if parent and parent != "/":
                boosted = frontier.boost_scores(parent, 3)
                if boosted:
                    logger.debug(f"  Boosted {boosted} sibling URLs under {parent}")

    # --- Summary ---
    logger.info(
        f"Smart crawl finished: {step}/{max_steps} steps taken, "
        f"{len(frontier)} links remaining in frontier, "
        f"{len(network.api_urls)} API endpoints observed"
    )
