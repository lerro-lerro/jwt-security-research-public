# JWT Security Research

A Playwright-based automated JWT vulnerability testing framework for thesis research. It discovers JWT tokens in web applications via intelligent crawling, then executes multiple JWT attack vectors to assess vulnerability.

**Core workflow:**

1. Login to the target application (automatic via sso-monitor, manual, or unauthenticated)
2. Smart crawling that prioritizes JWT-rich endpoints (profile, settings, API, etc.)
3. Real-time JWT capture from HTTP requests (URL params, headers, body, cookies)
4. Attack execution via `jwt_tool` for each unique token after crawling
5. Public key discovery and algorithm confusion (key confusion) attack pass
6. Response replay and result aggregation (JSON, CSV, HAR formats)
7. Vulnerability scoring with confidence classification

---

## Disclaimer

This is an academic research tool, published for **educational and authorized security testing only**. Use it exclusively against systems you own or have **explicit written permission** to test — unauthorized testing of third-party systems may be illegal in your jurisdiction.

This repository contains **only the tooling and a self-contained vulnerable test application**. No live targets, scan results, captured tokens, or session data from the original research are included. You are responsible for complying with all applicable laws and the terms of service of any system you test.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Login Modes](#login-modes)
3. [Project Structure](#project-structure)
4. [Files Documentation](#files-documentation)
5. [Attack Modes](#attack-modes)
6. [Key Recovery & Algorithm Confusion](#key-recovery--algorithm-confusion)
7. [Vulnerability Research Background](#vulnerability-research-background)
8. [Architecture & Data Flow](#architecture--data-flow)
9. [Docker Deployment](#docker-deployment)
10. [Output Files & Formats](#output-files--formats)
11. [Analysis Pipeline](#analysis-pipeline)
12. [Vulnerability Scoring](#vulnerability-scoring)
13. [Vulnerable Test Application](#vulnerable-test-application)
14. [Configuration Reference](#configuration-reference)
15. [CLI Reference](#cli-reference)
16. [Troubleshooting](#troubleshooting)
17. [Integration with sso-monitor](#integration-with-sso-monitor)
18. [Dependencies](#dependencies)
19. [License](#license)

---

## Quick Start

### Install Dependencies

```bash
cd login-crawl-attack
pip install -r requirements.txt
playwright install chromium
```

### Automatic Mode (sso-monitor)

```bash
python3 main.py \
  --task-id <landscape_task_id> \
  --sso-server localhost:8080 \
  --idp-username user@gmail.com \
  --idp-password password123
```

### Manual Mode (Interactive Login)

```bash
python3 main.py \
  --login-mode manual \
  --host https://example.com \
  --no-headless
```

### Unauthenticated Mode (No Login)

```bash
# Single host
python3 main.py \
  --login-mode noauth \
  --host example.com

# Batch from file
python3 main.py \
  --host-file hosts.csv
```

### Batch Processing (Last N Tasks)

```bash
python3 main.py \
  --last-n-tasks 5 \
  --sso-server localhost:8080 \
  --idp-username user@gmail.com \
  --idp-password password123
```

Results are saved to `data/<hostname_underscored>/` (e.g. `data/www_example_com/`).

---

## Login Modes

The tool supports three login modes:

### 1. Automatic (`--login-mode automatic`)

Default mode. Uses sso-monitor to perform automated SSO login.

- Requires a running sso-monitor service and a completed landscape analysis task
- Supports multiple hosts from one landscape analysis task
- Extracts session storage (cookies, localStorage) from sso-monitor
- Best for batch scanning and CI/CD pipelines

### 2. Manual (`--login-mode manual`)

Interactive browser-based login. Two sub-modes:

- **With `--host`**: Opens a browser directly to the target URL (bypasses sso-monitor). If a saved session exists in `saved_state/local_storage_login_data/<domain>/state.json`, it is automatically loaded.
- **Without `--host`**: Fetches hosts from sso-monitor landscape analysis, loads saved sessions if available, and opens the browser for each host.

Supports 2FA, MFA, and CAPTCHA-protected logins.

### 3. Unauthenticated (`--login-mode noauth`)

Crawls without any login. Used for:

- **Single host**: `--host example.com`
- **Batch from file**: `--host-file hosts.csv` (one hostname per line, or CSV — auto-detects Tranco format `rank,domain`)

Supports `--resume` (default enabled) to skip already-completed hosts via `.completed` sentinel files. The browser is recycled every N hosts (`--browser-recycle-interval`, default 50) to limit memory growth.

### Mode Comparison

| Feature | Automatic | Manual | Noauth |
|---------|-----------|--------|--------|
| sso-monitor required | Yes | Optional | No |
| Multiple hosts | Yes | Single (with `--host`) | Yes (file) |
| User interaction | No | Optional | No |
| Session state | From sso-monitor | Saved file or manual | None |
| 2FA/MFA support | Limited | Full | N/A |
| Best for | Batch scanning | Testing/debugging | Public JWT discovery |

---

## Project Structure

```text
.
├── login-crawl-attack/                    # Main crawl + attack pipeline
│   ├── main.py                            # Main entrypoint
│   ├── src/                               # Core modules
│   │   ├── config.py                      # Dynamic per-host configuration
│   │   ├── crawl.py                       # Smart crawler with keyword scoring
│   │   ├── jwt_utils.py                   # JWT detection and decoding
│   │   ├── jwt_tool_wrapper.py            # Wrapper around jwt_tool attack modes
│   │   ├── attack_runner.py               # Attack orchestration and result storage
│   │   ├── key_recovery.py               # RSA public key discovery (JWKS, TLS, math recovery)
│   │   ├── key_confusion_attack.py       # Algorithm confusion attack (RS256→HS256)
│   │   ├── replay_utils.py                # HTTP replay and HAR generation
│   │   ├── sso_login_handler.py           # Automated SSO login via sso-monitor
│   │   ├── sso_monitor.py                 # sso-monitor API client
│   │   └── logging_setup.py               # Centralized logging config
│   ├── tools/                             # External tools
│   │   ├── jwt_tool.py                    # External: ticarpi/jwt_tool
│   │   ├── generate_jwt_keys.py           # RSA/EC key generation for jwt_tool
│   │   ├── run_temp_jwks_server.py        # JWKS server for jwks_spoof attacks
│   │   ├── jwks_server_entrypoint.sh      # JWKS server Docker entrypoint
│   │   └── extract_state_playwright.py    # Playwright state extraction utility
│   ├── tests/                             # End-to-end test suite
│   │   ├── run_e2e.sh                     # E2E test runner script
│   │   ├── cleanup_e2e.sh                 # E2E test cleanup
│   │   ├── validate_results.py            # Result validation for E2E tests
│   │   ├── test_key_confusion.py          # Key confusion attack tests
│   │   ├── test_random_signature.py       # Random-signature mutation unit tests
│   │   ├── docker-compose.e2e.yml         # E2E test Docker orchestration
│   │   └── docker-compose.vuln-e2e.yml    # Vulnerable app E2E test config
│   ├── scripts/                           # Shell scripts
│   │   └── verify_and_install_deps.sh     # Runtime dependency verification
│   ├── container_start.sh                 # Docker container startup script
│   ├── Dockerfile                         # Container image definition
│   ├── docker-compose.yml                 # Multi-worker container orchestration (10 workers)
│   ├── start.sh                           # Interactive Docker launcher
│   ├── start_slim.sh                      # Detached Docker launcher
│   ├── requirements.txt                   # Python dependencies
│   ├── jwt_tool_config/                   # jwt_tool configuration (mounted in Docker)
│   │   ├── jwtconf.ini
│   │   └── jwttool_custom_jwks.json
│   ├── saved_state/                       # Saved session states for manual mode
│   │   └── local_storage_login_data/
│   │       └── <domain>/state.json
│   ├── logs/                              # Execution logs (per-worker subdirs)
│   │   ├── worker-0/
│   │   ├── ...
│   │   └── execution_YYYY-MM-DD.log
│   └── data/                              # Output directory (per-host subdirs)
│       └── <hostname_underscored>/
│           ├── found_jwts_requests.json
│           ├── found_jwts_responses.json
│           ├── jwt_attack_results.json
│           ├── keys/                      # Recovered public keys (from key_recovery)
│           ├── jwt_requests.har
│           ├── jwt_requests_original.har
│           ├── jwt_requests_without_jwt.har
│           ├── jwt_requests_alg_none.har
│           ├── jwt_requests_null_signature.har
│           ├── jwt_requests_blank_password.har
│           ├── jwt_requests_psychic_signature.har
│           ├── jwt_requests_jwks_spoof.har
│           ├── jwt_requests_inline_jwks.har
│           ├── jwt_requests_key_confusion_*.har
│           └── execution.log
│
├── analysis/                              # Jupyter + DuckDB analysis pipeline
│   ├── docker-compose.yml                 # Jupyter Lab container (port 8889)
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── README.md
│   ├── VULN_SCORING.md                    # Vulnerability scoring methodology docs
│   ├── lib/
│   │   ├── __init__.py
│   │   ├── loader.py                      # DuckDB view creation over all data sources
│   │   └── vuln_scoring.py                # Multi-signal vulnerability scoring system
│   ├── notebooks/
│   │   └── 00_final_summary.ipynb         # Consolidated analysis (overview + findings + attacks)
│   └── reports/                           # PDF reports exported from the notebook (created on demand)
│
└── vulnerable_application/                # Intentionally vulnerable JWT test app (Docker)
    ├── docker-compose.yml                 # nginx + gateway + 7 per-vulnerability services
    ├── generate_keys.sh                   # Generates the RSA/EC keys the services need
    ├── nginx/default.conf                 # Reverse proxy (port 5000) → gateway & services
    ├── gateway/                           # Flask: HTML pages, JWT cookie issuance, JWKS
    │   ├── app.py
    │   ├── Dockerfile
    │   ├── requirements.txt
    │   └── templates/                     # base.html, index.html, vuln_page.html
    └── services/                          # One isolated service per vulnerability
        ├── secure/                        # PyJWT — correct RS256 (control)
        ├── alg_none/                      # Node jws@2.0.0 — CVE-2015-9235
        ├── null_sig/                      # PyJWT — CVE-2020-28637
        ├── blank_pw/                      # PyJWT, key="" — CWE-321
        ├── psychic_sig/                   # Java JDK 17 — CVE-2022-21449
        ├── jku_spoof/                     # PyJWT — CVE-2018-0114 (jku)
        └── jwk_inject/                    # Node node-jose@0.10.0 — CVE-2018-0114 (jwk)
```

---

## Files Documentation

### `main.py`

Main entrypoint. Orchestrates the whole pipeline: login → crawl → capture JWTs → attack → save results.

**Key functions:**

- `main()` — Parses CLI arguments, creates browser, dispatches to the appropriate login mode handler.
- `process_single_task()` — Dispatcher that routes to `_process_automatic_login()` or `_process_manual_login()` based on `login_mode`.
- `_process_automatic_login()` — Full sso-monitor automated login flow. Initializes `SSOLoginHandler`, runs login trace analysis, extracts storage per host, then calls `_crawl_and_attack_host()`.
- `_process_manual_login()` — Interactive login. If `direct_host` is provided, loads saved session state (if available) and crawls directly. Otherwise fetches hosts from sso-monitor and processes each.
- `_process_noauth_crawl()` — Crawls a single host without authentication. Protected by a `ContextWatchdog` that force-kills Chrome after `MAX_SECONDS_PER_HOST` seconds (default 300s) to prevent indefinite hangs.
- `_crawl_and_attack_host()` — Shared crawl+attack logic used by all modes:
  1. Creates an `AttackRunner` instance
  2. Registers `on_request` hook for real-time JWT detection
  3. Registers `on_response` hook to detect auth failures (401/403)
  4. Crawls all provided origins with `smart_crawl()`
  5. Re-injects localStorage after each page navigation (storage lock)
  6. After crawling completes, executes all queued JWT attacks
  7. Waits for pending attacks to finish (300s timeout)
  8. Saves results to disk
- `_inject_storage_init_script()` — Injects localStorage values before page JavaScript runs, with key locking to prevent page scripts from overwriting auth tokens.
- `_create_locked_storage_script()` — Generates JavaScript that injects localStorage values and intercepts `setItem`/`removeItem`/`clear` to protect auth keys. Also overrides `fetch` and `XMLHttpRequest` to force Authorization headers.
- `_reinject_storage_after_page_load()` — Re-applies storage lock after page navigation in case initialization scripts overwrite values.

**JWT capture flow:**
The `on_request` hook intercepts every HTTP request, filters to allowed hosts, extracts JWTs using `find_jwts_in_request()`, deduplicates by `(token, path)` pair, and queues captures for attack. Attacks are executed after crawling completes (not inside the async hook) to avoid context issues.

---

### `src/config.py`

Dynamic per-host configuration.

| Variable | Default | Description |
|----------|---------|-------------|
| `HEADLESS` | `True` | Run browser in headless mode |
| `TIMEOUT_MS` | `60000` | Navigation timeout in milliseconds |
| `CRAWL_STEPS` | `25` | Smart crawl iterations per host |
| `DATA_DIR` | `"data"` | Root output directory |
| `TARGET_HOST` | `None` | Current target (set via `set_host()`) |
| `BASE_DOMAIN` | `None` | Base domain (set via `set_host()`) |
| `HOST_DATA_DIR` | `None` | Per-host output dir (set via `set_host()`) |

**`set_host(hostname)`** — Extracts `TARGET_HOST` and `BASE_DOMAIN`, creates the per-host output directory `data/<hostname_underscored>/`.

**`is_allowed_host(host)`** — Security function that restricts crawling to the target domain and its subdomains. Strips port numbers. Prevents JWT token leakage to third-party domains.

```python
# After set_host("www.example.com"):
is_allowed_host("example.com")              # True (base domain)
is_allowed_host("api.example.com")          # True (subdomain)
is_allowed_host("example.com:8080")         # True (port stripped)
is_allowed_host("attacker.com")             # False
is_allowed_host("example.com.evil.com")     # False
```

**`get_host_data_files()`** — Returns a dict of output file paths for the current host:
- `found_reqs`: `found_jwts_requests.json`
- `found_resp`: `found_jwts_responses.json` (JWTs discovered in response bodies)
- `results`: `jwt_attack_results.json`
- `attacks_csv`: `attacks.csv` (currently not exported separately — data in JSON)
- `jwt_har`: `jwt_requests.har`
- `log`: `execution.log`

---

### `src/crawl.py`

Smart crawler that prioritizes JWT-rich paths using keyword scoring.

**Keyword categories:**
- `PRIMARY_KEYWORDS` (+15 points): `profile`, `account`, `settings`, `dashboard`, `user`, `orders`, `billing`, `payments`, `wallet`, etc.
- `SECONDARY_KEYWORDS` (+8 points): `api`, `graphql`, `auth`, `oauth`, `token`, `session`, `v1`, `v2`, etc.
- `NEGATIVE_KEYWORDS` (−25 points): `logout`, `signup`, `delete`, `static`, `blog`, `help`, `privacy`, etc.

**`score_url(url, link_text="")`** — Scores a URL for JWT-discovery potential. Considers path keywords, link text, query parameters, UUID segments, path depth (sweet spot 2-4), and SPA fragment routes.

**`smart_crawl(page, max_steps)`** — Main crawl loop:
1. Extracts links from rendered DOM (works with SPAs)
2. Discovers API endpoints from XHR/fetch traffic passively
3. Probes common JWT-bearing paths (`PROBE_PATHS`: `/api/me`, `/api/user`, `/api/profile`, `/graphql`, etc.)
4. Navigates to the highest-scoring unvisited link
5. Uses adaptive timeouts (fast/normal/slow based on past page load times)
6. Skips file extensions (`.css`, `.js`, `.png`, etc.), non-HTTP schemes, locale prefixes, analytics subdomains
7. Repeats until `max_steps` reached or no new links found

---

### `src/jwt_utils.py`

JWT detection and decoding utilities.

- **`CRAWL_JWT_REGEX`** — Strict regex matching JWT format: `eyJ<header>.<payload>.<signature>`. Uses word boundary assertions to avoid false positives.
- **`b64url_decode(data)`** — Base64url decode with automatic padding.
- **`decode_jwt_payload(token)`** — Decodes the JWT payload (middle part) to a dict. Returns `None` on failure.
- **`find_jwts_in_text(text)`** — Finds all JWT-like strings in arbitrary text.
- **`find_jwts_in_request(url, headers, body)`** — Extracts unique JWTs from a complete HTTP request. Searches URL, all header values, parsed Cookie header values, and body. Returns deduplicated list.

---

### `src/jwt_tool_wrapper.py`

Wrapper around `ticarpi/jwt_tool` for running exploit modes.

**`JWT_ATTACK_MODES`** — Dictionary of enabled attack modes:

| Mode | Flag | Description |
|------|------|-------------|
| `alg_none` | `-X a` | Algorithm set to `"none"` (signature bypass) |
| `null_signature` | `-X n` | Empty/null signature |
| `blank_password` | `-X b` | Blank password accepted in signature |
| `psychic_signature` | `-X p` | ECDSA CVE-2022-21449 |
| `jwks_spoof` | `-X s` | Spoof JWKS via jku/x5u claim |
| `inline_jwks` | `-X i` | Inject inline JWKS in token |

Key confusion (`-X k`) is not run via jwt_tool — it is handled by the dedicated `key_confusion_attack.py` module, which uses the target's actual recovered public key (see [Key Recovery & Algorithm Confusion](#key-recovery--algorithm-confusion)).

**`check_jwt_tool_dependencies()`** — Verifies that `pycryptodomex` and `termcolor` are importable.

**`run_jwt_tool(token)`** — Runs all enabled attack modes on a JWT token. Returns `(mutated_tokens, variant_labels, attack_mode_names)`.
- Executes `jwt_tool.py` as a subprocess for each mode
- Captures stdout and stderr separately
- Extracts mutations from stdout using regex
- Handles jwt_tool's non-zero exit codes gracefully (some modes return exit code 1 even when mutations are successfully generated)
- Deduplicates results

---

### `src/attack_runner.py`

Attack orchestration and result persistence.

**`AttackRunner`** class:

- **`register_and_attack(page, cap)`** — Entry point for processing a captured JWT. Increments `pending_attacks` counter, calls `_execute_attack()`, decrements on completion. Skips if `attack_queue_closed` is set.
- **`_execute_attack(context, cap)`** — Complete attack workflow:
  1. **ORIGINAL**: Replays the unchanged token, records response status
  2. **WITHOUT_JWT**: Replays with token removed and Authorization header stripped (control test to verify JWT enforcement)
  3. **jwt_tool**: Generates attack variants via `run_jwt_tool()`
  4. **Attack replays**: Replays each mutated token, comparing responses to ORIGINAL
  5. Records all results in JSON structure and HAR entries grouped by attack type
- **`run_key_confusion_pass(context, host)`** — Second-pass attack after standard attacks complete:
  1. Collects all captured tokens
  2. Calls `discover_all_public_keys()` to find the target's RSA public key
  3. For each discovered key, generates algorithm confusion variants via `run_key_confusion_attack()`
  4. Replays each variant and records results
- **`wait_for_pending_attacks(timeout_ms=30000)`** — Polls until all pending attacks complete. Returns `False` on timeout.
- **`save_to_disk()`** — Persists results:
  - `found_jwts_requests.json` — Raw captures with decoded JWT payloads
  - `jwt_attack_results.json` — Structured results (response bodies stripped to save space)
  - `jwt_requests.har` — HAR 1.2 with original captures (synthetic responses)
  - `jwt_requests_<attack_name>.har` — Separate HAR per attack type with actual HTTP responses

---

### `src/replay_utils.py`

HTTP replay and HAR generation utilities.

- **`normalize_url(url)`** — Strips `blob:` prefix (Playwright artifact) and whitespace.
- **`status_with_word(status_code)`** — Converts status code to `"200 OK"` format.
- **`replay_request(context, capture, new_token, label, remove_auth_header=False)`** — Replays a captured request with a (possibly mutated) token:
  - Substitutes the original JWT with `new_token` in URL, headers, and body
  - Validates the host is still in allowed domain (prevents token leaking)
  - Only allows `http`/`https` schemes
  - Executes via Playwright's `context.request.fetch()` (isolated from page navigation)
  - Captures response status, headers, and body (truncated to 100KB)
  - Returns a dict with status, timing, error details
- **`cap_to_har_entry(cap)`** — Converts a captured request to HAR 1.2 entry (synthetic response).
- **`cap_to_har_entry_for_attack(capture, replay, remove_auth_header)`** — Builds a complete HAR entry with the mutated token in the request and the actual response from replay.

---

### `src/sso_login_handler.py`

Automated login handler using sso-monitor for SSO environments.

**`SSOLoginHandler`** class:

- **`__init__(server_addr, admin_username, admin_password, idp_username, idp_password)`** — Initializes connection to sso-monitor API.
- **`run_login_trace_analysis(landscape_task_id, timeout=900, reRunLoginTrace=True)`** — Performs automated login:
  1. Fetches landscape task and checks for recognized IDPs (currently only Google supported)
  2. If `reRunLoginTrace=True`: creates a new login trace task, waits for completion
  3. If `reRunLoginTrace=False`: uses existing login trace results
  4. Extracts storage files grouped by host
  5. Returns `Dict[host, List[storage_file]]` or `None` on failure
- **`get_storage_state(storage_file)`** — Retrieves session storage from sso-monitor (cookies, localStorage, sessionStorage).

---

### `tools/run_temp_jwks_server.py`

JWKS server for `jwks_spoof` attacks. Serves the public key from `jwt_tool_config/jwttool_custom_jwks.json` at `/.well-known/jwks.json`.

- Runs on port 8000 (configurable via `JWKS_PORT` env var)
- Listens on all interfaces inside the Docker container
- Used by jwt_tool's `-X s` mode to spoof JWKS

---

### `src/key_recovery.py`

Discovers the target's RSA public keys for algorithm confusion attacks. Multiple approaches tried in order of reliability:

- **`discover_all_public_keys(host, tokens, key_dir)`** — Main entry point. Runs all discovery methods and saves found keys as PEM files in `key_dir`. Returns list of `(pem_path, source_description)` tuples.
- **JWT header extraction** — Parses `x5c` inline certificates and fetches keys from `jku`/`x5u` URLs.
- **TLS certificate extraction** — Connects to the target host and extracts the RSA public key from the TLS certificate.
- **Well-known endpoint discovery** — Probes 13+ common JWKS/OIDC paths (e.g., `/.well-known/jwks.json`, `/.well-known/openid-configuration`, Keycloak paths).
- **Mathematical recovery** — Given 2+ RS256 signatures over different messages, recovers the RSA modulus using GCD of the signature relations.

---

### `src/key_confusion_attack.py`

Algorithm confusion attack module.

- **`run_key_confusion_attack(token, pubkey_pem_path)`** — Generates HMAC-signed variants of a JWT token using the target's RSA public key as the HMAC secret.
  - Produces variants for HS256, HS384, HS512 using full PEM bytes
  - Also produces variants using stripped PEM (raw base64 key data without header/footer)
  - Returns list of `(mutated_token, label)` tuples

---

### `container_start.sh`

Docker container startup script. Sequence:
1. Verify/install Python dependencies (`scripts/verify_and_install_deps.sh`)
2. Generate JWT keys (`tools/generate_jwt_keys.py`)
3. Start Xvfb virtual display (`:99`)
4. Start Fluxbox window manager
5. Start x11vnc on port 5900
6. Start JWKS server
7. Launch the main crawler

### `scripts/verify_and_install_deps.sh`

Runtime dependency verification script. Checks each critical package can be imported (`pycryptodomex`, `playwright`, `pymongo`, `requests`, `termcolor`, `ratelimit`, `PyJWT`, `cryptography`). If any are missing, reinstalls from `requirements.txt`.

---

## Attack Modes

Each attack mode tests a different JWT vulnerability:

| Attack | Vulnerability | What It Does |
|--------|--------------|--------------|
| `alg_none` | Server accepts `"alg": "none"` (CVE-2015-2951 class) | Removes signature, sets algorithm to none |
| `null_signature` | Server ignores missing/null signature (CVE-2020-28042) | Replaces signature with empty/null values |
| `blank_password` | HMAC secret is empty string | Re-signs with blank password |
| `psychic_signature` | ECDSA CVE-2022-21449 | Forges signature using ECDSA vulnerability |
| `jwks_spoof` | Server fetches untrusted JWKS via `jku`/`x5u` | Injects attacker-controlled JWKS URL |
| `inline_jwks` | Server accepts embedded JWK in token header (CVE-2018-0114) | Adds public key inline, signs with attacker key |
| `key_confusion` | Algorithm confusion RS256↔HS256 (CVE-2016-10555) | Signs with HMAC using target's RSA public key as secret (second pass) |

### Control Tests

Each JWT is also tested with:
- **ORIGINAL**: Replays the unchanged token (baseline — expected 200)
- **WITHOUT_JWT**: Replays with token removed and Authorization header stripped (expected 401/403 — confirms JWT enforcement)
- **RANDOM_SIGNATURE**: Replays the token with its signature replaced by random bytes of the same length (expected 401/403 — confirms the signature is actually verified)

### Interpreting Results

A **successful attack** means a mutated token returns the same status as ORIGINAL:

```csv
capture_index,kind,label,status_code
1,ORIGINAL,original,200
1,WITHOUT_JWT,control,401          # JWT is validated
1,attack,alg_none #1,200           # VULNERABLE — unsigned token accepted
1,attack,inline_jwks #1,403        # Not vulnerable
```

---

## Key Recovery & Algorithm Confusion

After standard attacks complete, the pipeline runs a **second-pass key confusion attack** that exploits servers trusting the JWT `alg` header without validation (CVE-2016-10555).

### Public Key Discovery (`src/key_recovery.py`)

The key recovery module attempts to discover the target's RSA public key using multiple approaches, tried in order of reliability:

1. **JWT headers** — Extract from `x5c` inline certificates or fetch from `jku`/`x5u` URLs
2. **TLS certificate** — Extract the RSA public key from the target's TLS certificate
3. **Well-known endpoints** — Fetch from JWKS/OIDC discovery endpoints (e.g., `/.well-known/jwks.json`, `/.well-known/openid-configuration`, Keycloak paths, etc.)
4. **Mathematical recovery** — Recover the RSA modulus from 2+ RS256 JWT signatures

Discovered keys are saved to `data/<hostname>/keys/` for reuse and analysis.

### Algorithm Confusion Attack (`src/key_confusion_attack.py`)

For each discovered public key, generates HMAC-signed token variants:

- Changes `alg` from RS256 to HS256, HS384, or HS512
- Signs using HMAC with the RSA public key (PEM format) as the secret
- Also tries with stripped PEM (raw key bytes without header/footer) for implementations that use raw key data

This produces up to 6 variants per key (3 HMAC algorithms x 2 key formats). Each variant is replayed against the target and results are stored alongside other attack results.

### Integration

The key confusion pass is orchestrated by `AttackRunner.run_key_confusion_pass()`, which is called after all standard jwt_tool attacks and replays are complete.

---

## Vulnerability Research Background

This project tests JWT vulnerabilities based on [RFC 8725 (JWT Best Current Practices)](https://www.ietf.org/archive/id/draft-ietf-oauth-rfc8725bis-00.txt) and SSO data from [SSO-MONITOR](https://sso-monitor.me/).

### Vulnerabilities Tested (Online)

| # | Vulnerability | CVE | Tested By This Tool |
|---|--------------|-----|:---:|
| 1 | alg:none | CVE-2015-2951 | Yes |
| 2 | Algorithm confusion (RS↔HS) | CVE-2016-10555 | Yes (`key_confusion`) |
| 3 | JWK injection (embedded JWK) | CVE-2018-0114 | Yes (`inline_jwks`) |
| 4 | Blank/empty HMAC secret | — | Yes |
| 5 | Null signature | CVE-2020-28042 | Yes |
| 6 | Sign/encrypt confusion (JWS↔JWE) | — | No |
| 7 | jku/x5u remote key fetch | — | Yes (`jwks_spoof`) |
| 8 | kid header injection | — | No |
| 9 | ECDSA Psychic Signatures | CVE-2022-21449 | Yes |
| 10 | Polyglot token | CVE-2022-39227 | No |

### Tool Comparison

| Vulnerability | jwt_tool | JWT Editor (Burp) | jwtXploiter | Nuclei |
|---|:---:|:---:|:---:|:---:|
| alg:none | x | x | x | * |
| Algorithm confusion | x | x | x | * |
| JWK injection | x | x | x | * |
| Blank HMAC secret | x | x | x | * |
| Null signature | x | x | x | * |
| jku/x5u | x | | x | * |
| Psychic Signatures | x | x | x | x |

x = native support, * = custom template needed

---

## Architecture & Data Flow

```
main.py
├── main()
│   ├── Login mode dispatch:
│   │   ├── automatic → _process_automatic_login()
│   │   │   ├── SSOLoginHandler.run_login_trace_analysis()
│   │   │   └── For each host → _crawl_and_attack_host()
│   │   ├── manual → _process_manual_login()
│   │   │   ├── Load saved session (or fresh context)
│   │   │   └── _crawl_and_attack_host()
│   │   └── noauth → _process_noauth_crawl()
│   │       └── _crawl_and_attack_host()
│   │
│   └── _crawl_and_attack_host()
│       ├── page.on('request') → on_request()
│       │   ├── find_jwts_in_request()
│       │   └── Queue JWT captures
│       ├── page.on('response') → on_response()
│       │   └── Detect auth failures, re-inject storage
│       ├── smart_crawl()           # Crawl all origins
│       ├── For each queued JWT:
│       │   └── AttackRunner.register_and_attack()
│       │       ├── replay_request() [ORIGINAL]
│       │       ├── replay_request() [WITHOUT_JWT]
│       │       ├── run_jwt_tool()   # Generate mutations
│       │       └── replay_request() [each variant]
│       ├── wait_for_pending_attacks()
│       ├── AttackRunner.run_key_confusion_pass()
│       │   ├── discover_all_public_keys()
│       │   │   ├── Extract from JWT headers (x5c, jku, x5u)
│       │   │   ├── Extract from TLS certificate
│       │   │   ├── Fetch from well-known JWKS/OIDC endpoints
│       │   │   └── Mathematical recovery from RS256 signatures
│       │   └── For each key + token:
│       │       ├── run_key_confusion_attack()  # HS256/384/512
│       │       └── replay_request() [each variant]
│       └── AttackRunner.save_to_disk()
│           ├── found_jwts_requests.json
│           ├── jwt_attack_results.json
│           └── jwt_requests_*.har
```

### localStorage Key Locking

When a saved session state is applied, page JavaScript can overwrite auth tokens stored in localStorage. The tool prevents this with a generic localStorage locking mechanism:

1. **Before page load**: Injects init script that sets all localStorage values and intercepts `setItem`, `removeItem`, and `clear` to prevent modification of protected keys.
2. **After page load**: Re-injects if page initialization overwrites values.
3. **Fetch/XHR override**: Forces Authorization header on API requests using the stored token.

This works generically across all websites without requiring site-specific knowledge.

---

## Docker Deployment

### Multi-Worker Setup

The `docker-compose.yml` runs 15 parallel crawler workers (`jwt-crawler-0` through `jwt-crawler-14`), plus a dedicated JWKS server service. Each worker processes a slice of the host file via `--worker-id` and `--total-workers`. Each worker writes to its own subdirectory in `logs/` and shares the `data/` directory (no conflicts since each host gets its own subdirectory). The JWKS server runs as a separate service (`jwks-server`) with a shared volume, and workers wait for it to be healthy before starting.

### Build and Run

```bash
cd login-crawl-attack

# Using start scripts (recommended):
./start.sh              # Interactive: full rebuild + foreground logs
./start_slim.sh         # Detached: no rebuild, logs to logs/execution_YYYY-MM-DD.log

# Or manually:
docker compose build --no-cache
docker compose up -d

# Stop all workers:
docker compose down
```

### Container Services

Each worker exposes its own VNC port, and the JWKS server runs as a shared service:

| Service | Ports | Description |
|---------|-------|-------------|
| VNC | 6900-6914 → 5900 | Remote browser viewing per worker |
| JWKS Server | (internal only) | Shared service serving JWKS for `jwks_spoof` attacks |

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SSO_SERVER_HOST` | `sso-monitor-api-server-1` | sso-monitor server hostname |
| `SSO_SERVER_PORT` | `8080` | sso-monitor server port |
| `MONGODB_HOST` | `sso-monitor-mongodb-1` | MongoDB hostname |
| `MONGODB_PORT` | `27017` | MongoDB port |
| `JWKS_PORT` | `8000` | JWKS server port |
| `JWKS_HOST` | `0.0.0.0` | JWKS server bind address |
| `DISPLAY` | `:99` | X display for Xvfb |
| `WORKER_ID` | `0` | Worker index for host file sharding |

### Docker Volumes

| Mount | Container Path | Purpose |
|-------|--------------|---------|
| `./data` | `/app/data` | Persistent output results (shared) |
| `./logs/worker-N` | `/app/logs` | Per-worker log files |
| `./jwt_tool_config` | `/root/.jwt_tool_src` | jwt_tool configuration (read-only, copied to `/root/.jwt_tool` at startup) |
| `jwks-shared` | `/app/shared` | Shared JWKS readiness signal from JWKS server (read-only for workers) |
| `./saved_state` | `/app/saved_state` | Saved session states |
| `./hosts.csv` | `/app/hosts.csv` | Host file for batch crawling (read-only) |

### Networks

- `jwt-network` — Internal bridge network
- `sso-monitor-network` — External network (must exist before starting; run `docker network create sso-monitor-network` if needed)

### Host File for Docker

A 100-row sample `hosts.csv` is included; replace it with your own list (e.g. the full [Tranco](https://tranco-list.eu/) top-sites list) for real runs. The host file is expected at `./hosts.csv` (configurable via `HOST_FILE` env var). Supported formats:

```csv
# Tranco-style (rank,domain — auto-detected):
1,google.com
2,facebook.com

# Plain text (one per line):
google.com
facebook.com
```

**Important:** The hosts.csv file must exist before `docker compose up` — otherwise Docker creates it as a directory.

### Manual Login with Docker

```bash
# Run in foreground for interactive mode
docker compose up

# Connect VNC viewer to localhost:6900 (worker 0)
# Complete login manually in browser
# Crawler proceeds automatically
```

---

## Output Files & Formats

All output is organized per host in `data/<hostname_underscored>/`:

### `found_jwts_requests.json`

Raw captures with full request details and decoded JWT payloads:

```json
[
  {
    "jwt": "eyJ...",
    "jwt_payload_decoded": {"sub": "123", "email": "user@example.com", ...},
    "url": "https://example.com/api/me",
    "path": "/api/me",
    "method": "GET",
    "headers": {"authorization": "Bearer eyJ..."},
    "body": "",
    "jwt_id": 1
  }
]
```

### `jwt_attack_results.json`

Structured attack results (response bodies stripped for size):

```json
{
  "tokens": ["eyJ..."],
  "token_ids": [1],
  "captures": [
    {
      "jwt_id": 1,
      "token": "eyJ...",
      "request": {"url": "...", "path": "/api/me", "method": "GET"},
      "jwt_tool": {
        "attack_modes_attempted": ["alg_none", "null_signature", ...],
        "variants_generated": 9,
        "variant_labels": ["alg_none", "alg_none", "null_signature", ...]
      },
      "replays": [
        {"label": "ORIGINAL", "status": "200 OK", "status_code": 200, "ok": true},
        {"label": "WITHOUT_JWT", "status": "401 UNAUTHORIZED", "status_code": 401, "ok": false},
        {"label": "alg_none #1", "status": "401 UNAUTHORIZED", "status_code": 401, "ok": false}
      ]
    }
  ]
}
```

### `jwt_requests_<attack>.har`

Separate HAR 1.2 file per attack type containing actual HTTP request/response pairs. Entries are annotated with `_entry_id` for correlation. Import into Burp Suite or OWASP ZAP for detailed analysis.

### `execution.log`

Per-host detailed execution log for debugging.

---

## Analysis Pipeline

The `analysis/` directory provides a **Jupyter + DuckDB analytics pipeline** for exploring crawl results at scale.

### Quick Start

```bash
cd analysis
docker compose up --build
# Open http://localhost:8889 in your browser
```

The container mounts the crawler output directory (configurable in `docker-compose.yml`, default `../login-crawl-attack/data`) as `/data` (read-only) and exposes Jupyter Lab on port **8889**.

### DuckDB Views

`lib/loader.py` creates the following DuckDB views over all attack-pipeline output files:

| View | Source | Description |
|------|--------|-------------|
| `batch_progress` | `batch_progress*.log` | Per-host run records (deduplicated to latest entry per hostname) |
| `attack_results_raw` | `*/jwt_attack_results.json` | Raw JSON attack output with `host_dir` |
| `captures` | (derived) | Flattened JWT capture details |
| `replays` | (derived) | Fully flattened replays with `status_code` and `ok` flag |
| `found_jwts` | `*/found_jwts_requests.json` | Discovered JWTs with decoded payloads |
| `har_replays` | `*/jwt_requests_*.har` | HAR entries with full response body/headers |

**Note:** The `batch_progress` view deduplicates entries because the log files are append-only across multiple retry runs. Only the chronologically latest entry per hostname is kept.

### Notebooks

| Notebook | Description |
|----------|-------------|
| `00_final_summary.ipynb` | Consolidated analysis: batch run statistics, JWT discovery characteristics, attack effectiveness, vulnerability rates per attack type, and vulnerable host details |

### Output

Running the notebook produces an in-browser summary of vulnerable hosts (attack type and endpoint details), and can export PDF reports to `analysis/reports/` (created on demand).

See `analysis/README.md` for more detailed documentation.

---

## Vulnerability Scoring

The `analysis/lib/vuln_scoring.py` module implements a **multi-signal attack success detection** system with a three-phase pipeline:

1. **Phase 1 — Pre-classification filters**: Detects WAF/bot-protection pages (Cloudflare, Akamai, PerimeterX, Incapsula, DataDome, etc.), normalized equivalence between original and attack responses, and cases where the original request itself failed.

2. **Phase 2 — Content-type-aware signal computation**: Extracts signals differently for JSON, HTML, and text responses. Compares response bodies, status codes, and headers between attack variants and the original response.

3. **Phase 3 — Classification with confidence scoring**: Applies hard rules and confidence scoring to classify each attack replay as vulnerable or not, with confidence levels.

The scoring methodology is documented in detail in `analysis/VULN_SCORING.md`.

---

## Vulnerable Test Application

The `vulnerable_application/` directory contains a **Docker Compose stack of intentionally vulnerable JWT services** — used as a controlled test target to validate the attack pipeline. Each vulnerability runs in its **real** library and runtime (PyJWT, Node `jws`/`node-jose`, a deliberately vulnerable Java JDK) rather than a simulated check.

### Quick Start

```bash
cd vulnerable_application
./generate_keys.sh        # one-time: create the RSA/EC keys the services mount
docker compose up --build
```

The stack listens on port **5000** (nginx). The gateway auto-issues an RS256 JWT cookie (`session_token`) on HTML page visits; each `/api/v1/<vuln>` endpoint is a separate service that verifies the token a different way.

### Endpoints

| Endpoint | Service (library) | Vulnerability | CVE |
|----------|-------------------|---------------|-----|
| `/api/v1/secure` | `secure` (PyJWT) | None — correct RS256 (control) | N/A |
| `/api/v1/alg-none` | `alg_none` (Node `jws@2.0.0`) | Accepts `alg=none` | CVE-2015-9235 |
| `/api/v1/null-sig` | `null_sig` (PyJWT) | Accepts empty signature | CVE-2020-28637 |
| `/api/v1/blank-pw` | `blank_pw` (PyJWT) | HMAC with `key=""` | CWE-321 |
| `/api/v1/psychic-sig` | `psychic_sig` (Java JDK 17) | ECDSA `r=0, s=0` | CVE-2022-21449 |
| `/api/v1/jku-spoof` | `jku_spoof` (PyJWT) | Trusts `jku` URL | CVE-2018-0114 |
| `/api/v1/jwk-inject` | `jwk_inject` (Node `node-jose@0.10.0`) | Trusts embedded `jwk` | CVE-2018-0114 |

> The CVEs above identify the specific library/runtime each service reproduces. The class-level CVEs in [Attack Modes](#attack-modes) (e.g. CVE-2015-2951 for `alg:none`) may differ — they describe the vulnerability category rather than a particular implementation.

### Architecture

- **nginx** (`:5000`) — reverse proxy; routes HTML/JWKS to the gateway and each `/api/v1/<vuln>` to the matching service.
- **gateway** (Flask) — serves the HTML pages and `/vuln/<slug>` descriptions, exposes `/.well-known/jwks.json`, and auto-issues the RS256 `session_token` cookie (`kid="vuln-app-1"`). Signs with `/keys/rsa_private.pem`.
- **services/** — one container per vulnerability, each exposing `POST /verify` and verifying the token its own way. They verify with `/keys/rsa_public.pem` (and `/keys/ec_public.pem` for psychic-sig), shared read-only via the `keys/` volume.

Keys are created by `generate_keys.sh` (gitignored, never committed). This setup verifies that the crawl+attack pipeline correctly flags each vulnerability type against authentic library behavior.

### End-to-End Tests

The `login-crawl-attack/tests/` directory contains an E2E test suite that validates the full attack pipeline against the vulnerable application:

- **`run_e2e.sh`** — Launches the vulnerable app and crawler in Docker, runs the attack pipeline, then validates results.
- **`validate_results.py`** — Checks that attack results contain expected vulnerability detections for each endpoint.
- **`test_key_confusion.py`** — Dedicated tests for the key confusion attack, verifying that algorithm confusion variants are correctly generated and detected.
- **`docker-compose.e2e.yml`** / **`docker-compose.vuln-e2e.yml`** — Docker orchestration for E2E test environments.
- **`cleanup_e2e.sh`** — Cleans up test containers and data after a test run.

---

## Configuration Reference

### `src/config.py` Settings

| Setting | Value | Description |
|---------|-------|-------------|
| `HEADLESS` | `True` | Headless browser (required in containers) |
| `TIMEOUT_MS` | `60000` | Page navigation timeout (60s) |
| `CRAWL_STEPS` | `25` | Max crawl iterations per host |
| `DATA_DIR` | `"data"` | Root output directory |

### `main.py` Settings

| Setting | Value | Description |
|---------|-------|-------------|
| `MAX_JWTS_PER_PATH` | `5` | Max unique JWTs to process per URL path |

### Crawl Tuning

- **More JWT discovery**: Increase `CRAWL_STEPS` or use `--crawl-steps N`
- **More targeted**: Add keywords to `PRIMARY_KEYWORDS` / `SECONDARY_KEYWORDS` in `src/crawl.py`
- **Reduce noise**: Decrease `MAX_JWTS_PER_PATH`
- **Probe more API paths**: Add to `PROBE_PATHS` in `src/crawl.py`

---

## CLI Reference

```
usage: main.py [OPTIONS]

Login mode selection:
  --login-mode {automatic,manual,noauth}  Login mode (default: automatic)
  --host HOST                             Direct host URL for manual/noauth mode
  --host-file PATH                        File with hostnames for batch noauth crawling

Task selection (for automatic/manual with sso-monitor):
  --task-id TASK_ID                       Landscape analysis task ID
  --last-n-tasks N                        Process last N landscape analysis tasks

sso-monitor connection:
  --sso-server HOST:PORT                  sso-monitor address (default: 127.0.0.1:8080)
  --sso-username USERNAME                 Admin username (default: admin)
  --sso-password PASSWORD                 Admin password (default: changeme)
  --idp-username EMAIL                    IDP username for login (e.g., Google email)
  --idp-password PASSWORD                 IDP password

Browser control:
  --headless / --no-headless              Browser visibility (default: headless)
  --run-login-trace / --no-run-login-trace  Re-run login trace (default: True)

Crawl control:
  --crawl-steps N                         Override CRAWL_STEPS for this run
  --browser-recycle-interval N            Relaunch browser every N hosts in noauth (default: 50)
  --resume / --no-resume                  Skip completed hosts in batch mode (default: resume)

Worker sharding (for multi-container batch runs):
  --worker-id N                           Worker index for host file sharding (default: 0)
  --total-workers N                       Total number of parallel workers (default: 1)
```

---

## Troubleshooting

### No JWTs Found

- Verify the session was applied correctly (check logs for "Applied X cookies")
- Increase `CRAWL_STEPS` with `--crawl-steps 50`
- Check if the application uses JWTs in cookies (supported) or response bodies (not yet captured)
- Verify `is_allowed_host()` isn't blocking cross-subdomain API requests
- Add more entries to `PROBE_PATHS` in `src/crawl.py`

### Login Trace Analysis Timeout

- Verify landscape analysis completed in sso-monitor
- Check if the target has recognized SSO IDPs (currently only Google supported)
- Ensure IDP credentials are correct
- Use `--no-run-login-trace` to reuse existing traces

### DNS Resolution Failed

- Host extraction now prioritizes `login_page_url` from login trace results
- Automatically adds `www.` prefix if missing
- Verify the domain in landscape analysis is correct

### Attacks Timeout

- The per-host timeout is controlled by `MAX_SECONDS_PER_HOST` (default 300s / 5 minutes) in `main.py`
- This is enforced by the `ContextWatchdog`, a background thread that force-kills Chrome browser processes after the timeout expires
- Reduce `MAX_JWTS_PER_PATH` to process fewer tokens
- Check network connectivity to the target

### jwt_tool Dependency Issue

If jwt_tool fails with `"Cryptodome libraries not imported"`:

```bash
# In Docker container
docker exec jwt-crawler-0 bash /app/scripts/verify_and_install_deps.sh

# Or manually
pip install pycryptodomex>=3.23.0 termcolor>=2.0.0
```

The container startup script (`container_start.sh`) automatically verifies and installs dependencies.

### jwt_tool Returns Exit Code 1

This is expected behavior. jwt_tool sometimes returns exit code 1 even when mutations are successfully generated. The wrapper handles this gracefully — it only logs as failed if both the exit code is non-zero AND no mutations were extracted from stdout.

### Browser Closes Before Attacks Complete

Fixed by the attack synchronization mechanism in `AttackRunner`:
- `pending_attacks` counter tracks in-flight attacks
- `wait_for_pending_attacks()` blocks until all attacks complete
- `attack_queue_closed` flag prevents new attacks from starting during save

### Storage Overwritten by Page JavaScript

Fixed by localStorage key locking:
- Init scripts inject and protect all saved localStorage values
- `setItem`, `removeItem`, and `clear` are intercepted for protected keys
- Storage is re-injected after each page navigation
- Works across www/non-www origin variations

### Headless Mode in Containers

`HEADLESS = True` is required in Docker containers (no X display). For manual login in Docker, connect via VNC to port 6900 (worker 0).

### Worker Stops After Watchdog Timeout

If a worker container exits with code **137** (SIGKILL) after a watchdog timeout, the process-killing logic may be too aggressive. The `ContextWatchdog` uses `pgrep -x chrome` to find Chrome *browser* processes and explicitly skips the Playwright Node.js driver process. If Chrome processes are not found, the watchdog logs a warning but the crawl continues. The Docker `restart: unless-stopped` policy will restart the container, and `--resume` skips already-completed hosts.

---

## Integration with sso-monitor

This tool integrates with [sso-monitor](https://sso-monitor.me/), a separate service that:

1. **Landscape Analysis**: Discovers login pages and SSO identity providers
2. **Login Trace Analysis**: Performs automated login, captures authenticated sessions
3. **Session Storage**: Stores cookies, localStorage, sessionStorage in MinIO/S3

### Workflow

```
sso-monitor: Landscape Analysis
  └──> Discovers login pages and SSO IDPs on target domain

sso-monitor: Login Trace Analysis
  └──> Performs automated login via discovered IDP
  └──> Captures authenticated session storage

jwt-security-research (this tool):
  └──> Fetches session from sso-monitor
  └──> Applies session to Playwright browser context
  └──> Crawls authenticated pages
  └──> Captures and attacks JWTs
```

### Database Collections

| Collection | Purpose |
|------------|---------|
| `landscape_analysis_tres` | Landscape analysis results with task IDs |
| `login_trace_analysis_tres` | Login trace results with session storage references |
| `top_sites_lists` | Tranco list domains for bulk analysis |

### Prerequisites

- sso-monitor service running and accessible
- Landscape analysis completed on target domain(s)
- Valid IDP credentials (e.g., Google account)

---

## Dependencies

### Python Packages (requirements.txt)

```
playwright>=1.45.0
pymongo>=4.0.0
requests>=2.28.0
pycryptodomex>=3.23.0
termcolor>=2.0.0
ratelimit>=2.2.1
PyJWT>=2.6.0
cryptography>=41.0.0
beautifulsoup4>=4.11.0
gmpy2>=2.1.0          # math-based RSA key recovery (needs system GMP/MPFR/MPC libs)
```

### System Requirements

- Python 3.10+
- Playwright Chromium (`playwright install chromium`)
- Docker (for containerized deployment)
- VNC client (for manual login in Docker)

### Optional

- cloudflared (for JWKS server tunneling — needed for `jwks_spoof` external attacks)
- sso-monitor service (required for automatic mode)

---

## License

No formal open-source license is currently applied — by default this means **all rights reserved**. If you want others to be able to reuse the code, add a license file (e.g. MIT or Apache-2.0).

Regardless of license, this is a research tool intended for **educational and authorized security testing only** — see the [Disclaimer](#disclaimer) at the top.
