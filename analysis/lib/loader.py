"""
DuckDB helper: create views over all attack-pipeline data sources in one call.

Views created
-------------
batch_progress      – parsed batch_progress.log (timestamp, status, duration_s, hostname)
attack_results_raw  – raw jwt_attack_results.json rows with host_dir extracted from path
captures            – flattened captures from attack_results_raw
replays             – fully flattened replays (host_dir, jwt_id, request_url, label, status_code, ok)
found_jwts          – all found_jwts_requests.json rows with host_dir + decoded payload columns
har_replays         – flattened HAR entries with full response body/headers from replay HAR files
"""

import glob as _glob
import os
import re
import duckdb


DATA_DIR = os.environ.get("DATA_DIR", "/data")


def create_views(con: duckdb.DuckDBPyConnection | None = None) -> duckdb.DuckDBPyConnection:
    """
    Register all analysis views.  Returns the connection for chaining.

    Parameters
    ----------
    con : duckdb connection, optional
        Pass an existing connection to reuse it.  A new in-memory connection
        is created when omitted.
    """
    if con is None:
        con = duckdb.connect()

    _create_batch_progress(con)
    _create_attack_results(con)
    _create_found_jwts(con)
    _create_har_replays(con)
    return con


# ---------------------------------------------------------------------------
# batch_progress.log
# ---------------------------------------------------------------------------

def _create_batch_progress(con: duckdb.DuckDBPyConnection) -> None:
    # Support both a single batch_progress.log and per-worker files
    # (batch_progress_w0.log, batch_progress_w1.log, …)
    log_paths = sorted(_glob.glob(os.path.join(DATA_DIR, "batch_progress*.log")))

    # Read raw lines and parse with a regex — DuckDB's CSV reader struggles
    # with irregular whitespace in the pipe-separated format.
    pattern = re.compile(
        r"^(?P<timestamp>\S+)\s*\|\s*(?P<status>\S+)\s*\|\s*(?P<duration_raw>[\d.]+)s\s*\|\s*(?P<hostname>.+)$"
    )

    rows = []
    for log_path in log_paths:
        with open(log_path) as fh:
            for line in fh:
                m = pattern.match(line.strip())
                if m:
                    rows.append(
                        (
                            m.group("timestamp"),
                            m.group("status").strip(),
                            float(m.group("duration_raw")),
                            m.group("hostname").strip(),
                        )
                    )

    con.execute(
        """
        CREATE OR REPLACE TABLE _batch_progress_staging
            (timestamp VARCHAR, status VARCHAR, duration_s DOUBLE, hostname VARCHAR)
        """
    )
    if rows:
        con.executemany(
            "INSERT INTO _batch_progress_staging VALUES (?, ?, ?, ?)", rows
        )

    # The batch_progress logs are *append-only* across multiple retry runs,
    # so the same hostname can appear several times (once per attempt).
    # Keep only the chronologically latest entry per hostname.
    con.execute(
        """
        CREATE OR REPLACE VIEW batch_progress AS
        SELECT ts, status, duration_s, hostname
        FROM (
            SELECT
                strptime(timestamp, '%Y-%m-%dT%H:%M:%SZ') AS ts,
                status,
                duration_s,
                hostname,
                ROW_NUMBER() OVER (
                    PARTITION BY hostname
                    ORDER BY timestamp DESC
                ) AS _rn
            FROM _batch_progress_staging
        )
        WHERE _rn = 1
        """
    )


# ---------------------------------------------------------------------------
# jwt_attack_results.json
# ---------------------------------------------------------------------------

def _create_attack_results(con: duckdb.DuckDBPyConnection) -> None:
    glob = os.path.join(DATA_DIR, "*/jwt_attack_results.json")

    # Check whether any files match before creating views to avoid DuckDB errors.
    matched = con.execute(
        "SELECT COUNT(*) FROM glob(?)", [glob]
    ).fetchone()[0]

    if matched == 0:
        _create_empty_attack_views(con)
        return

    con.execute(
        f"""
        CREATE OR REPLACE VIEW attack_results_raw AS
        SELECT
            -- extract host directory name from the file path
            regexp_extract(filename, '.*/([^/]+)/jwt_attack_results\\.json$', 1) AS host_dir,
            filename,
            tokens,
            captures
        FROM read_json_auto(
            '{glob}',
            filename = true,
            union_by_name = true,
            ignore_errors = true
        )
        """
    )

    con.execute(
        """
        CREATE OR REPLACE VIEW captures AS
        SELECT
            host_dir,
            cap.jwt_id,
            cap.token,
            cap.request.url   AS request_url,
            cap.request.path  AS request_path,
            cap.request.method AS request_method,
            cap.jwt_tool.attack_modes_attempted  AS attack_modes,
            cap.jwt_tool.variants_generated AS variants_count,
            cap.replays
        FROM attack_results_raw,
             UNNEST(captures) AS t(cap)
        """
    )

    con.execute(
        """
        CREATE OR REPLACE VIEW replays AS
        SELECT
            host_dir,
            cap.jwt_id,
            cap.request.url  AS request_url,
            cap.request.path AS request_path,
            r.label,
            r.status_code,
            r.ok,
            r.error
        FROM attack_results_raw,
             UNNEST(captures) AS t(cap),
             UNNEST(cap.replays) AS r(r)
        """
    )


def _create_empty_attack_views(con: duckdb.DuckDBPyConnection) -> None:
    for view, cols in [
        ("attack_results_raw", "host_dir VARCHAR, filename VARCHAR, tokens JSON, captures JSON"),
        ("captures", "host_dir VARCHAR, jwt_id BIGINT, token VARCHAR, request_url VARCHAR, request_path VARCHAR, request_method VARCHAR, attack_modes JSON, variants_count BIGINT, replays JSON"),
        ("replays", "host_dir VARCHAR, jwt_id BIGINT, request_url VARCHAR, request_path VARCHAR, label VARCHAR, status_code BIGINT, ok BOOLEAN, error VARCHAR"),
    ]:
        con.execute(
            f"CREATE OR REPLACE VIEW {view} AS SELECT * FROM (VALUES (NULL)) t(x) WHERE false LIMIT 0"
        )


# ---------------------------------------------------------------------------
# found_jwts_requests.json
# ---------------------------------------------------------------------------

def _create_found_jwts(con: duckdb.DuckDBPyConnection) -> None:
    glob = os.path.join(DATA_DIR, "*/found_jwts_requests.json")

    matched = con.execute(
        "SELECT COUNT(*) FROM glob(?)", [glob]
    ).fetchone()[0]

    if matched == 0:
        con.execute(
            """
            CREATE OR REPLACE VIEW found_jwts AS
            SELECT * FROM (VALUES (NULL)) t(x) WHERE false LIMIT 0
            """
        )
        return

    con.execute(
        f"""
        CREATE OR REPLACE VIEW found_jwts AS
        SELECT
            regexp_extract(filename, '.*/([^/]+)/found_jwts_requests\\.json$', 1) AS host_dir,
            jwt,
            -- to_json() converts MAP(VARCHAR, JSON) → proper JSON type so
            -- ->>'key' extraction operators work in notebook queries
            to_json(jwt_payload_decoded) AS jwt_payload_decoded,
            url,
            path,
            method,
            jwt_id
        FROM read_json_auto(
            '{glob}',
            filename = true,
            union_by_name = true,
            ignore_errors = true
        )
        """
    )


# ---------------------------------------------------------------------------
# HAR replay files (response bodies + headers from attack replays)
# ---------------------------------------------------------------------------

def _create_har_replays(con: duckdb.DuckDBPyConnection) -> None:
    glob = os.path.join(DATA_DIR, "*/jwt_requests_*.har")

    matched = con.execute(
        "SELECT COUNT(*) FROM glob(?)", [glob]
    ).fetchone()[0]

    if matched == 0:
        con.execute(
            """
            CREATE OR REPLACE VIEW har_replays AS
            SELECT * FROM (VALUES (NULL)) t(x) WHERE false LIMIT 0
            """
        )
        return

    con.execute(
        f"""
        CREATE OR REPLACE VIEW har_replays AS
        SELECT
            regexp_extract(filename, '.*/([^/]+)/jwt_requests_[^/]+\\.har$', 1)
                AS host_dir,
            regexp_extract(e.comment, 'label=([^,]+)', 1)  AS label,
            TRY_CAST(regexp_extract(e.comment, 'jwt_id=(\\d+)', 1) AS INTEGER)
                AS jwt_id,
            e.response.status       AS status_code,
            e.response.content.text AS body_text,
            e.response.content.size AS body_size,
            e.request.url           AS request_url,
            e.response.content.mimeType AS content_type,
            e.response.headers AS response_headers,
        FROM read_json_auto(
            '{glob}',
            filename = true,
            union_by_name = true,
            ignore_errors = true
        ) h,
        UNNEST(h.log.entries) AS t(e)
        -- Exclude raw capture HAR (jwt_requests.har) whose comments start
        -- with "JWT:" and have synthetic status=0 responses.
        WHERE e.comment NOT LIKE 'JWT:%'
        """
    )
