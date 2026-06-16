# JWT Security Research - Analysis

This directory contains the final analysis environment for the JWT security study.
It loads the crawl/attack outputs into DuckDB, exposes them as notebook-friendly views, and produces a single professor-facing Jupyter notebook with the most important results.

The current workflow is intentionally simple:

1. mount one attack-results dataset into the analysis container;
2. open Jupyter Lab;
3. run [`00_final_summary.ipynb`](./notebooks/00_final_summary.ipynb);
4. review the `vulnerable_hosts_summary.csv` it exports to `notebooks/`.

The README no longer hardcodes global findings because the exact numbers depend on the dataset mounted by `docker-compose.yml`.

---

## Directory structure

```text
analysis/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── README.md
├── lib/
│   ├── __init__.py
│   ├── loader.py
│   └── vuln_scoring.py
└── notebooks/
    ├── 00_final_summary.ipynb
    └── vulnerable_hosts_summary.csv   # generated when the notebook runs
```

---

## Getting started

```bash
cd jwt-security-research/analysis
docker compose up --build
```

Then open `http://localhost:8889` in a browser.

Jupyter Lab starts with `notebooks/` as the working directory, so the main notebook to open is:

- [`notebooks/00_final_summary.ipynb`](./notebooks/00_final_summary.ipynb)

---

## Dataset mount

The current [`docker-compose.yml`](./docker-compose.yml) mounts:

```text
../login-crawl-attack/data -> /data
```

inside the container.

If you want to analyze a different crawl/attack run, update that volume path before starting the service.

The container also mounts:

- `./notebooks -> /app/notebooks`
- `./lib -> /app/lib`

and sets:

- `DATA_DIR=/data`

---

## What the analysis loads

[`lib/loader.py`](./lib/loader.py) is the entry point used by the notebook:

```python
from lib.loader import create_views

con = create_views()
```

It creates the following DuckDB views:

| View | Source | Purpose |
|---|---|---|
| `batch_progress` | `batch_progress*.log` | Latest per-host crawl status and duration |
| `attack_results_raw` | `*/jwt_attack_results.json` | Raw attack output per host |
| `captures` | derived from `attack_results_raw` | Flattened JWT-bearing requests |
| `replays` | derived from `attack_results_raw` | Flattened replay results with `label`, `status_code`, `ok`, and `error` |
| `found_jwts` | `*/found_jwts_requests.json` | Discovered JWTs and decoded payload metadata |
| `har_replays` | `*/jwt_requests_*.har` | Replay response bodies, content types, and headers for deeper scoring |

The `har_replays` view is what enables response-content comparison, not just status-code analysis.

---

## Main notebook

[`notebooks/00_final_summary.ipynb`](./notebooks/00_final_summary.ipynb) is the single final report notebook.

It summarizes:

- scan coverage;
- JWT prevalence and algorithm distribution;
- raw HTTP replay success rates for `ORIGINAL`, `WITHOUT_JWT`, and forged-token variants;
- final replay classification after multi-signal scoring;
- the final list of suspicious or vulnerable hosts.

The notebook is designed for presentation, so it intentionally keeps only the most important tables and figures.

---

## How success is reported

The notebook uses two different ideas of "success", and they should not be confused.

### 1. Raw HTTP replay success rate

The replay chart reports a simple transport/application-level acceptance metric:

```text
success rate = number of replays with ok = True / total number of replays
```

Here, `ok` comes from Playwright's `resp.ok` flag recorded during request replay.

This metric is useful for quick comparison, but it is not enough on its own to prove an authentication bypass.
For example, an endpoint may still return an HTTP-success response containing an error page or fallback content.

### 2. Final attack classification

The actual decision about whether a forged token likely worked is made by the multi-signal scorer in [`lib/vuln_scoring.py`](./lib/vuln_scoring.py).

For each forged replay, the method compares:

- `ORIGINAL`: the same request with the real token;
- `WITHOUT_JWT`: the same request with the token removed;
- forged replay: the same request with a mutated token.

The forged replay is considered successful only when it behaves more like the authenticated `ORIGINAL` response than the unauthenticated `WITHOUT_JWT` response.

---

## Multi-signal scoring

[`lib/vuln_scoring.py`](./lib/vuln_scoring.py) implements a three-phase pipeline.

### Phase 1: pre-classification filters

The scorer first removes cases that are not reliable to interpret:

- `ORIGINAL` already failed;
- the response looks like a WAF / captcha / bot-protection page;
- `ORIGINAL` and `WITHOUT_JWT` are effectively the same, so the endpoint does not clearly distinguish authenticated from unauthenticated access.

Such cases are marked `NOT_EVALUABLE`.

### Phase 2: content-aware signals

If the replay is evaluable, four signals are computed:

1. `structure`
   For JSON responses, the scorer compares JSON key structure.
   For HTML responses, it compares tag sequence.
   For plain text, it falls back to text similarity.

2. `error semantics`
   The scorer checks whether the forged replay introduces explicit rejection language such as `error`, `unauthorized`, `forbidden`, or `denied`.

3. `body size`
   The scorer checks whether the forged response length is closer to `ORIGINAL` or to `WITHOUT_JWT`.

4. `status code`
   The scorer checks whether the forged replay's HTTP status behaves more like `ORIGINAL` or more like `WITHOUT_JWT`.

Signal weights:

- structure: `0.35`
- error semantics: `0.25`
- body size: `0.20`
- status code: `0.20`

### Phase 3: hard rules and thresholds

After the weighted score is computed, additional rules reduce obvious false positives:

- `401` / `403` on the forged replay when `ORIGINAL` was accepted;
- new rejection/error semantics absent from `ORIGINAL`;
- WAF triggered only by the forged replay.

Final labels:

- `VULNERABLE` if score `>= 0.75`
- `SUSPICIOUS` if `0.50 <= score < 0.75`
- `NOT_VULNERABLE` if score `< 0.50`

In short, an attack is treated as successful only when several independent signals all suggest that the forged replay behaves like a valid authenticated request rather than like a rejected request.

---

## Output artifact

When the notebook is executed, it writes:

- `notebooks/vulnerable_hosts_summary.csv`

This CSV contains the flagged replay rows or host-level summary generated from the currently mounted dataset.
Its exact contents depend on the latest notebook execution.

---

## Data flow

```text
attack pipeline output (/data)
        |
        |-- batch_progress*.log
        |-- <host>/jwt_attack_results.json
        |-- <host>/found_jwts_requests.json
        |-- <host>/jwt_requests_*.har
        v
lib/loader.py -> create_views()
        |
        |-- batch_progress
        |-- attack_results_raw / captures / replays
        |-- found_jwts
        |-- har_replays
        v
notebooks/00_final_summary.ipynb
        |
        v
notebooks/vulnerable_hosts_summary.csv
```

---

## Requirements

[`requirements.txt`](./requirements.txt) installs:

- `duckdb`
- `jupyterlab`
- `pandas`
- `matplotlib`
- `seaborn`

These are enough to run the final notebook inside the analysis container.
