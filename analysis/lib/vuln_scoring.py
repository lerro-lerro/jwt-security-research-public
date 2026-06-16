"""
Multi-signal JWT attack success detection.

Three-phase pipeline:
  Phase 1 — Pre-classification filters (WAF, normalized equivalence, orig failed)
  Phase 2 — Content-type-aware signal computation (JSON / HTML / text)
  Phase 3 — Classification with hard rules and confidence scoring
"""

import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Optional

import pandas as pd

# ---------------------------------------------------------------------------
# Phase 1: Pre-classification filters
# ---------------------------------------------------------------------------

WAF_BODY_PATTERNS = [
    # Cloudflare
    re.compile(r"Attention Required.*Cloudflare", re.I | re.S),
    re.compile(r"cf[-_]ray", re.I),
    re.compile(r"Checking if the site connection is secure", re.I),
    re.compile(r"Enable JavaScript and cookies to continue", re.I),
    re.compile(r"cloudflare\.com/5xx-error", re.I),
    # ShieldSquare / Radware
    re.compile(r"ShieldSquare Captcha", re.I),
    re.compile(r"window\.SSJSInternal", re.I),
    # Akamai
    re.compile(r"Reference\s*#\s*[\da-f]{2,}\.[\da-f]+", re.I),
    re.compile(r"Access Denied.*not have permission", re.I | re.S),
    # PerimeterX / HUMAN
    re.compile(r"perimeterx", re.I),
    re.compile(r"_pxhd", re.I),
    re.compile(r"human challenge", re.I),
    # Incapsula / Imperva
    re.compile(r"incapsula", re.I),
    re.compile(r"_incap_ses", re.I),
    # DataDome
    re.compile(r"datadome", re.I),
    # Generic bot-gate patterns
    re.compile(r"<title>Access Denied</title>", re.I),
    re.compile(r"please\s+enable\s+javascript.*cookie", re.I | re.S),
    re.compile(r"are\s+you\s+a\s+human", re.I),
    re.compile(r"captcha", re.I),
]


def is_waf_page(body: str) -> bool:
    """Return True if the body looks like a WAF / bot-protection page."""
    if not body:
        return False
    for pat in WAF_BODY_PATTERNS:
        if pat.search(body[:20_000]):
            return True
    return False


# --- Normalized equivalence ---

_NORM_PATTERNS = [
    # UUIDs
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I), "<UUID>"),
    # Hex tokens >= 16 chars
    (re.compile(r"[0-9a-f]{16,}", re.I), "<HEX>"),
    # ISO timestamps
    (re.compile(r"\d{4}-\d{2}-\d{2}T[\d:.Z+\-]+"), "<ISO_DATE>"),
    # Unix timestamps (10-13 digits)
    (re.compile(r"\b\d{10,13}\b"), "<TIMESTAMP>"),
    # Base64-ish blobs >= 24 chars
    (re.compile(r"[A-Za-z0-9+/=_\-]{24,}"), "<B64>"),
]


def normalize_dynamic(text: str) -> str:
    """Strip dynamic tokens/IDs/timestamps so near-identical pages compare equal."""
    for pat, repl in _NORM_PATTERNS:
        text = pat.sub(repl, text)
    return text


def normalized_similarity(a: str, b: str) -> float:
    """SequenceMatcher ratio on normalized texts (first 10 KB)."""
    na = normalize_dynamic(a)[:10_000]
    nb = normalize_dynamic(b)[:10_000]
    if not na and not nb:
        return 1.0
    if not na or not nb:
        return 0.0
    return SequenceMatcher(None, na, nb).ratio()


# ---------------------------------------------------------------------------
# Phase 2: Content-type-aware signals
# ---------------------------------------------------------------------------

def _safe_str(v) -> str:
    if v is None or (isinstance(v, float) and pd.isna(v)):
        return ""
    return str(v)


def _detect_content_strategy(content_type: str, body: str) -> str:
    ct = (content_type or "").lower()
    if "json" in ct:
        return "json"
    body_stripped = body.strip()
    if body_stripped.startswith("{") or body_stripped.startswith("["):
        try:
            json.loads(body_stripped)
            return "json"
        except (json.JSONDecodeError, TypeError):
            pass
    if "html" in ct or body_stripped.startswith("<"):
        return "html"
    return "text"


# --- JSON signals ---

def _extract_keys(obj, prefix: str = "") -> set:
    keys = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            keys.add(path)
            keys.update(_extract_keys(v, path))
    elif isinstance(obj, list) and obj:
        keys.add(f"{prefix}[]")
        keys.update(_extract_keys(obj[0], f"{prefix}[]"))
    return keys


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


ERROR_JSON_KEYS = frozenset(
    {"error", "fault", "message", "errorcode", "statuscode",
     "errors", "detail", "reason", "code", "errormessage"}
)
ERROR_JSON_VALUES = frozenset(
    {"unauthorized", "denied", "invalid", "forbidden", "expired",
     "rejected", "unauthenticated", "access denied", "denied access",
     "not authorized", "authentication required"}
)


def _json_has_error(obj) -> bool:
    if isinstance(obj, dict):
        lower_keys = {k.lower() for k in obj.keys()}
        if ERROR_JSON_KEYS & lower_keys:
            return True
        for v in obj.values():
            if isinstance(v, str) and v.lower().strip() in ERROR_JSON_VALUES:
                return True
            if _json_has_error(v):
                return True
    elif isinstance(obj, list):
        for item in obj[:5]:
            if _json_has_error(item):
                return True
    return False


def _try_parse_json(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def _json_signals(atk_body: str, orig_body: str, nojwt_body: str) -> dict:
    atk_obj = _try_parse_json(atk_body)
    orig_obj = _try_parse_json(orig_body)
    nojwt_obj = _try_parse_json(nojwt_body)

    # Signal J1: key-set overlap (structure)
    if atk_obj is not None and orig_obj is not None:
        atk_keys = _extract_keys(atk_obj)
        orig_keys = _extract_keys(orig_obj)
        nojwt_keys = _extract_keys(nojwt_obj) if nojwt_obj is not None else set()
        sim_orig = _jaccard(atk_keys, orig_keys)
        sim_nojwt = _jaccard(atk_keys, nojwt_keys)
        signal_structure = max(0.0, sim_orig - sim_nojwt)
    else:
        # Fallback to text similarity
        signal_structure = _text_body_sim(atk_body, orig_body, nojwt_body)

    # Signal J2: error semantics
    orig_is_error = _json_has_error(orig_obj) if orig_obj is not None else False
    atk_is_error = _json_has_error(atk_obj) if atk_obj is not None else False
    if not orig_is_error and atk_is_error:
        signal_error = 0.0
    else:
        signal_error = 1.0

    return {"signal_structure": signal_structure, "signal_error": signal_error,
            "atk_has_error": atk_is_error, "orig_has_error": orig_is_error}


# --- HTML signals ---

_TAG_RE = re.compile(r"</?(\w+)[^>]*>")


def _extract_tag_seq(html: str) -> str:
    return " ".join(m.group(1) for m in _TAG_RE.finditer(html[:30_000]))


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_HEADING_RE = re.compile(r"<h[1-3][^>]*>(.*?)</h[1-3]>", re.I | re.S)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")

HTML_ERROR_TITLE_PATTERNS = [
    re.compile(r"(401|403|404|500|error|denied|unauthorized|forbidden)", re.I),
]


def _html_signals(atk_body: str, orig_body: str, nojwt_body: str) -> dict:
    # Signal H1: tag-sequence similarity
    atk_tags = _extract_tag_seq(atk_body)
    orig_tags = _extract_tag_seq(orig_body)
    nojwt_tags = _extract_tag_seq(nojwt_body)

    sim_orig = SequenceMatcher(None, atk_tags[:5000], orig_tags[:5000]).ratio() if atk_tags and orig_tags else 0.0
    sim_nojwt = SequenceMatcher(None, atk_tags[:5000], nojwt_tags[:5000]).ratio() if atk_tags and nojwt_tags else 0.0
    signal_structure = max(0.0, sim_orig - sim_nojwt)

    # Signal H2: error in title/headings
    atk_title_m = _TITLE_RE.search(atk_body or "")
    orig_title_m = _TITLE_RE.search(orig_body or "")
    atk_title = (atk_title_m.group(1).strip() if atk_title_m else "").lower()
    orig_title = (orig_title_m.group(1).strip() if orig_title_m else "").lower()

    atk_title_has_error = any(p.search(atk_title) for p in HTML_ERROR_TITLE_PATTERNS)
    orig_title_has_error = any(p.search(orig_title) for p in HTML_ERROR_TITLE_PATTERNS)
    if not orig_title_has_error and atk_title_has_error:
        signal_error = 0.0
    else:
        signal_error = 1.0

    return {"signal_structure": signal_structure, "signal_error": signal_error,
            "atk_has_error": atk_title_has_error, "orig_has_error": orig_title_has_error}


# --- Text fallback signals ---

def _text_body_sim(atk_body: str, orig_body: str, nojwt_body: str) -> float:
    a, b, c = atk_body[:10_000], orig_body[:10_000], nojwt_body[:10_000]
    if not a and not b:
        sim_orig = 1.0
    elif not a or not b:
        sim_orig = 0.0
    else:
        sim_orig = SequenceMatcher(None, a, b).ratio()

    if not a and not c:
        sim_nojwt = 1.0
    elif not a or not c:
        sim_nojwt = 0.0
    else:
        sim_nojwt = SequenceMatcher(None, a, c).ratio()

    return max(0.0, sim_orig - sim_nojwt)


TEXT_ERROR_KEYWORDS = frozenset([
    "error", "unauthorized", "invalid", "denied", "forbidden",
    "expired", "rejected", "fault", "unauthenticated",
])


def _text_signals(atk_body: str, orig_body: str, nojwt_body: str) -> dict:
    signal_structure = _text_body_sim(atk_body, orig_body, nojwt_body)

    orig_kw = {kw for kw in TEXT_ERROR_KEYWORDS if kw in orig_body.lower()}
    atk_kw = {kw for kw in TEXT_ERROR_KEYWORDS if kw in atk_body.lower()}
    new_errors = atk_kw - orig_kw
    signal_error = 0.0 if new_errors else 1.0

    return {"signal_structure": signal_structure, "signal_error": signal_error,
            "atk_has_error": bool(atk_kw - orig_kw), "orig_has_error": False}


# --- Shared signals (body size + status code) ---

def _size_ratio_signal(atk_len: int, orig_len: int, nojwt_len: int) -> float:
    if orig_len == nojwt_len:
        return 0.0  # can't differentiate by size
    if orig_len == 0 and nojwt_len == 0:
        return 0.0
    max_diff = max(abs(orig_len - nojwt_len), 1)
    dist_orig = abs(atk_len - orig_len) / max_diff
    dist_nojwt = abs(atk_len - nojwt_len) / max_diff
    denom = dist_orig + dist_nojwt
    if denom == 0:
        return 0.5
    return max(0.0, min(1.0, dist_nojwt / denom))


def _status_signal(atk_status, orig_status, nojwt_status) -> float:
    if atk_status == orig_status and atk_status != nojwt_status:
        return 1.0  # matches orig, differs from nojwt
    if atk_status == nojwt_status and atk_status != orig_status:
        return 0.0  # matches rejection
    if atk_status == orig_status == nojwt_status:
        return 0.3  # all same — non-informative
    # Partial credit
    if atk_status is not None and 200 <= atk_status < 300 and orig_status is not None and 200 <= orig_status < 300:
        return 0.4
    return 0.1


# ---------------------------------------------------------------------------
# Phase 3: Classification
# ---------------------------------------------------------------------------

WEIGHTS = {
    "structure": 0.35,
    "error": 0.25,
    "size": 0.20,
    "status": 0.20,
}


@dataclass
class ScoringResult:
    classification: str
    score: float
    confidence: str
    strategy: str = ""
    signal_structure: float = 0.0
    signal_error: float = 0.0
    signal_size: float = 0.0
    signal_status: float = 0.0
    atk_has_error: bool = False
    orig_has_error: bool = False
    sim_to_orig: Optional[float] = None
    sim_to_nojwt: Optional[float] = None
    notes: str = ""


def score_attack_replay(
    atk_body: str, atk_status, atk_content_type: str,
    orig_body: str, orig_status,
    nojwt_body: str, nojwt_status,
) -> ScoringResult:
    """Score a single attack replay against its ORIGINAL and WITHOUT_JWT baselines."""
    atk_body = _safe_str(atk_body)
    orig_body = _safe_str(orig_body)
    nojwt_body = _safe_str(nojwt_body)

    # --- Phase 1: Pre-classification filters ---

    # Filter 1A: WAF detection
    orig_is_waf = is_waf_page(orig_body)
    if orig_is_waf:
        return ScoringResult("NOT_EVALUABLE_WAF", 0.0, "HIGH",
                             notes="ORIGINAL is a WAF/captcha page")
    atk_is_waf = is_waf_page(atk_body)
    nojwt_is_waf = is_waf_page(nojwt_body)
    if nojwt_is_waf and not orig_is_waf:
        # WITHOUT_JWT gets WAF but ORIGINAL doesn't — endpoint requires auth,
        # but we can't evaluate attack against WAF-blocked nojwt baseline.
        # If attack also triggers WAF, it was blocked.
        if atk_is_waf:
            return ScoringResult("NOT_VULNERABLE", 0.0, "HIGH",
                                 notes="Attack triggered WAF/captcha (same as WITHOUT_JWT)")

    # Filter 1B: Original failed
    if orig_status is not None and orig_status >= 400:
        return ScoringResult("NOT_EVALUABLE_ORIG_FAILED", 0.0, "HIGH",
                             notes=f"ORIGINAL returned status {orig_status}")

    # Filter 1C: Normalized equivalence
    norm_sim = normalized_similarity(orig_body, nojwt_body)
    if norm_sim >= 0.95 and (orig_status == nojwt_status or orig_status is None or nojwt_status is None):
        return ScoringResult("NOT_EVALUABLE_NO_DIFF", 0.0, "HIGH",
                             notes=f"ORIGINAL ≈ WITHOUT_JWT (normalized similarity={norm_sim:.3f})")

    # Also check exact equality (fast path)
    if orig_body == nojwt_body and orig_status == nojwt_status:
        return ScoringResult("NOT_EVALUABLE_NO_DIFF", 0.0, "HIGH",
                             notes="ORIGINAL == WITHOUT_JWT (exact match)")

    # --- Phase 2: Content-type-aware signals ---

    strategy = _detect_content_strategy(atk_content_type, orig_body)

    if strategy == "json":
        sigs = _json_signals(atk_body, orig_body, nojwt_body)
    elif strategy == "html":
        sigs = _html_signals(atk_body, orig_body, nojwt_body)
    else:
        sigs = _text_signals(atk_body, orig_body, nojwt_body)

    signal_size = _size_ratio_signal(len(atk_body), len(orig_body), len(nojwt_body))
    signal_status = _status_signal(atk_status, orig_status, nojwt_status)

    raw_score = (
        WEIGHTS["structure"] * sigs["signal_structure"]
        + WEIGHTS["error"] * sigs["signal_error"]
        + WEIGHTS["size"] * signal_size
        + WEIGHTS["status"] * signal_status
    )

    # --- Phase 3: Hard rules and classification ---

    notes_parts = []

    # Hard rule 1: unambiguous rejection status
    if atk_status in (401, 403) and orig_status is not None and 200 <= orig_status < 300:
        raw_score = min(raw_score, 0.20)
        notes_parts.append(f"Hard rule: attack returned {atk_status} vs orig {orig_status}")

    # Hard rule 2: attack introduces error semantics absent from original
    if sigs.get("atk_has_error") and not sigs.get("orig_has_error"):
        raw_score = min(raw_score, 0.30)
        notes_parts.append("Hard rule: attack has error semantics absent from ORIGINAL")

    # Hard rule 3: WAF only on attack (not caught by Phase 1 filters)
    if atk_is_waf and not orig_is_waf:
        raw_score = min(raw_score, 0.15)
        notes_parts.append("Hard rule: attack triggered WAF but ORIGINAL did not")

    score = round(raw_score, 3)

    if score >= 0.75:
        classification = "VULNERABLE"
    elif score >= 0.50:
        classification = "SUSPICIOUS"
    else:
        classification = "NOT_VULNERABLE"

    # Confidence
    if classification == "NOT_VULNERABLE":
        if atk_status in (401, 403):
            confidence = "HIGH"
        elif sigs.get("atk_has_error") and not sigs.get("orig_has_error"):
            confidence = "HIGH"
        else:
            confidence = "MEDIUM"
    elif classification == "VULNERABLE":
        positive = sum(1 for s in [sigs["signal_structure"], sigs["signal_error"],
                                    signal_size, signal_status] if s > 0.7)
        confidence = "HIGH" if positive >= 3 else ("MEDIUM" if positive >= 2 else "LOW")
    else:
        confidence = "LOW"

    return ScoringResult(
        classification=classification,
        score=score,
        confidence=confidence,
        strategy=strategy,
        signal_structure=round(sigs["signal_structure"], 3),
        signal_error=round(sigs["signal_error"], 3),
        signal_size=round(signal_size, 3),
        signal_status=round(signal_status, 3),
        atk_has_error=sigs.get("atk_has_error", False),
        orig_has_error=sigs.get("orig_has_error", False),
        notes="; ".join(notes_parts) if notes_parts else "",
    )


# ---------------------------------------------------------------------------
# Batch scoring (for use from notebooks)
# ---------------------------------------------------------------------------

def score_dataframe(attacks: pd.DataFrame) -> pd.DataFrame:
    """
    Score a DataFrame of attack replays.

    Expected columns:
      body_text, status_code, content_type      — attack replay
      orig_body, orig_status                    — ORIGINAL baseline
      nojwt_body, nojwt_status                  — WITHOUT_JWT baseline

    Returns a new DataFrame with scoring columns appended.
    """
    results = []
    for _, row in attacks.iterrows():
        r = score_attack_replay(
            atk_body=row.get("body_text"),
            atk_status=row.get("status_code"),
            atk_content_type=row.get("content_type", ""),
            orig_body=row.get("orig_body"),
            orig_status=row.get("orig_status"),
            nojwt_body=row.get("nojwt_body"),
            nojwt_status=row.get("nojwt_status"),
        )
        results.append({
            "classification": r.classification,
            "score": r.score,
            "confidence": r.confidence,
            "strategy": r.strategy,
            "signal_structure": r.signal_structure,
            "signal_error": r.signal_error,
            "signal_size": r.signal_size,
            "signal_status": r.signal_status,
            "atk_has_error": r.atk_has_error,
            "orig_has_error": r.orig_has_error,
            "notes": r.notes,
        })

    score_df = pd.DataFrame(results, index=attacks.index)
    return pd.concat([attacks, score_df], axis=1)


def cross_attack_consistency(scored: pd.DataFrame) -> pd.DataFrame:
    """
    Flag (host_dir, jwt_id) groups where attack variants show inconsistent
    classifications, suggesting the result may need manual review.
    """
    grouped = scored.groupby(["host_dir", "jwt_id"]).agg(
        n_vulnerable=("classification", lambda x: (x == "VULNERABLE").sum()),
        n_suspicious=("classification", lambda x: (x == "SUSPICIOUS").sum()),
        n_not_vuln=("classification", lambda x: (x == "NOT_VULNERABLE").sum()),
        n_not_eval=("classification", lambda x: x.str.startswith("NOT_EVALUABLE").sum()),
        score_mean=("score", "mean"),
        score_std=("score", "std"),
        labels=("label", lambda x: ", ".join(sorted(set(x)))),
    ).reset_index()

    grouped["inconsistent"] = (
        (grouped["n_vulnerable"] > 0) & (grouped["n_not_vuln"] > 0)
    ) | (grouped["score_std"] > 0.2)

    # Hard rule: if all variants produce same classification and
    # it's SUSPICIOUS, downgrade — likely a generic block page
    all_same_susp = (
        (grouped["n_suspicious"] > 0)
        & (grouped["n_vulnerable"] == 0)
        & (grouped["n_not_vuln"] == 0)
        & (grouped["n_not_eval"] == 0)
    )
    grouped["all_variants_suspicious"] = all_same_susp

    return grouped
