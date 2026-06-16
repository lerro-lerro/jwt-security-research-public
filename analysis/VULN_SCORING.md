# How `vuln_scoring.py` Works

This document explains, in a precise but schematic way, how
[`analysis/lib/vuln_scoring.py`](./lib/vuln_scoring.py) decides whether a
forged JWT replay looks successful.

The file does **not** prove a vulnerability from a single HTTP status code.
Instead, it compares the forged replay with two baselines:

- `ORIGINAL`: same request with the real token
- `WITHOUT_JWT`: same request with the token removed

Core rule:

- a forged replay is interesting only if it behaves more like `ORIGINAL` than
  like `WITHOUT_JWT`

---

## 1. Inputs and outputs

The main function is:

```python
score_attack_replay(
    atk_body, atk_status, atk_content_type,
    orig_body, orig_status,
    nojwt_body, nojwt_status,
)
```

Input meaning:

- `atk_*`: replay done with a forged or mutated token
- `orig_*`: replay done with the original token
- `nojwt_*`: replay done with the token removed

Returned object:

- `classification`
- `score`
- `confidence`
- `strategy`
- individual signal values
- helper flags such as `atk_has_error`
- `notes` with rule-based explanations

Possible main classifications:

- `VULNERABLE`
- `SUSPICIOUS`
- `NOT_VULNERABLE`
- `NOT_EVALUABLE_*`

---

## 2. High-level pipeline

The module works in three phases:

1. pre-classification filters
2. signal computation
3. hard rules + final classification

The order matters:

- first remove bad or ambiguous cases
- then compute evidence
- then apply conservative overrides

---

## 3. Phase 1: pre-classification filters

Before any score is computed, the module checks whether the replay can be
judged reliably.

### 3.1 WAF / bot-protection detection

Function:

- `is_waf_page(body)`

It searches the beginning of the response body for known patterns related to:

- Cloudflare
- Akamai
- ShieldSquare / Radware
- PerimeterX / HUMAN
- Imperva / Incapsula
- DataDome
- generic captcha / access denied pages

Effects:

- if `ORIGINAL` is a WAF page -> `NOT_EVALUABLE_WAF`
- if `WITHOUT_JWT` is WAF and the forged replay is also WAF -> `NOT_VULNERABLE`

Reason:

- a WAF page is not the application response we want to compare

### 3.2 Original baseline failed

Rule:

- if `orig_status >= 400` -> `NOT_EVALUABLE_ORIG_FAILED`

Reason:

- if the authenticated baseline is already failing, there is no trustworthy
  "success" reference to compare against

### 3.3 `ORIGINAL` and `WITHOUT_JWT` are effectively the same

Functions:

- `normalize_dynamic(text)`
- `normalized_similarity(a, b)`

Normalization replaces dynamic values such as:

- UUIDs
- long hex strings
- ISO timestamps
- unix timestamps
- long base64-like blobs

Then it computes a `SequenceMatcher` similarity on the first `10 KB`.

Rule:

- if normalized similarity is at least `0.95` and statuses are equal or
  missing -> `NOT_EVALUABLE_NO_DIFF`
- exact equality is also checked as a fast path

Reason:

- if the endpoint returns almost the same response with and without the token,
  then the endpoint is not clearly discriminating authenticated from
  unauthenticated access

---

## 4. Phase 2: choose comparison strategy

Function:

- `_detect_content_strategy(content_type, body)`

Possible strategies:

- `json`
- `html`
- `text`

Selection logic:

- if MIME type contains `json` -> `json`
- else if the body starts like valid JSON -> `json`
- else if MIME type contains `html` or body starts with `<` -> `html`
- else -> `text`

Reason:

- response comparison must depend on content type
- JSON APIs should not be compared in the same way as HTML pages

---

## 5. Phase 2: signal computation

Four signals are eventually combined:

- structure
- error semantics
- body size
- status code

The exact structure/error logic depends on the chosen strategy.

### 5.1 JSON strategy

Functions:

- `_try_parse_json`
- `_extract_keys`
- `_jaccard`
- `_json_has_error`
- `_json_signals`

#### Structure signal

The code extracts nested JSON key paths.

Example:

```json
{"user": {"id": 1, "name": "alice"}, "items": [{"sku": "x"}]}
```

becomes a set like:

- `user`
- `user.id`
- `user.name`
- `items[]`
- `items[].sku`

Then it computes:

- `sim_orig = jaccard(keys(atk), keys(orig))`
- `sim_nojwt = jaccard(keys(atk), keys(nojwt))`
- `signal_structure = max(0, sim_orig - sim_nojwt)`

Meaning:

- high score if the forged replay has a JSON structure closer to the
  authenticated baseline than to the rejected baseline

#### Error-semantics signal

The code looks for error indicators in JSON:

- error-like keys: `error`, `message`, `detail`, `code`, ...
- error-like values: `unauthorized`, `forbidden`, `denied`, ...

Rule:

- if the attack response introduces error semantics not present in the
  original -> `signal_error = 0.0`
- otherwise -> `signal_error = 1.0`

### 5.2 HTML strategy

Functions:

- `_extract_tag_seq`
- `_html_signals`

#### Structure signal

The code extracts the sequence of HTML tags from the first `30 KB`.

Example:

- dashboard page and dashboard page with different values can still look close
- dashboard page vs login page usually has a different tag pattern

Then it computes:

- similarity of forged tag sequence to `ORIGINAL`
- similarity of forged tag sequence to `WITHOUT_JWT`
- `signal_structure = max(0, sim_orig - sim_nojwt)`

#### Error-semantics signal

The code inspects the HTML `<title>` and headings for patterns like:

- `401`
- `403`
- `error`
- `unauthorized`
- `forbidden`

If the forged replay introduces such signals and the original does not:

- `signal_error = 0.0`

Else:

- `signal_error = 1.0`

### 5.3 Text fallback strategy

Functions:

- `_text_body_sim`
- `_text_signals`

#### Structure signal

The module uses `SequenceMatcher` on the first `10 KB` of text:

- `sim_orig = similarity(atk, orig)`
- `sim_nojwt = similarity(atk, nojwt)`
- `signal_structure = max(0, sim_orig - sim_nojwt)`

Important:

- this does **not** require exact equality
- it measures whether the attack response text pattern is closer to
  `ORIGINAL` than to `WITHOUT_JWT`

#### Error-semantics signal

It checks for keywords like:

- `error`
- `unauthorized`
- `forbidden`
- `denied`
- `expired`

If the attack introduces new rejection keywords:

- `signal_error = 0.0`

Else:

- `signal_error = 1.0`

---

## 6. Shared signals

These are computed regardless of strategy.

### 6.1 Body-size signal

Function:

- `_size_ratio_signal(atk_len, orig_len, nojwt_len)`

This compares only the response lengths, not the content.

Logic:

- if attack length is closer to original length than to no-token length ->
  score goes up
- if original and no-token lengths are identical -> this signal is not useful

Meaning:

- a successful bypass often returns a page/API payload of similar size to the
  authenticated one

### 6.2 Status-code signal

Function:

- `_status_signal(atk_status, orig_status, nojwt_status)`

Rules:

- attack status == original status and differs from no-token -> `1.0`
- attack status == no-token status and differs from original -> `0.0`
- all equal -> `0.3`
- both attack and original are 2xx -> `0.4`
- otherwise -> `0.1`

Meaning:

- matching the authenticated baseline is strong evidence
- matching the rejection baseline is strong negative evidence

---

## 7. Weighted score

Weights:

- structure: `0.35`
- error: `0.25`
- size: `0.20`
- status: `0.20`

Formula:

```python
raw_score =
    0.35 * signal_structure +
    0.25 * signal_error +
    0.20 * signal_size +
    0.20 * signal_status
```

Why this matters:

- structure is treated as the most informative signal
- error semantics is next most important
- size and status are useful support signals, but not dominant alone

---

## 8. Phase 3: hard rules

After computing the weighted score, the module applies conservative overrides
to reduce false positives.

### Hard rule 1: explicit rejection status

If:

- attack returned `401` or `403`
- and original returned `2xx`

Then:

- `raw_score = min(raw_score, 0.20)`

### Hard rule 2: new rejection semantics

If:

- the forged replay has rejection/error semantics
- and the original does not

Then:

- `raw_score = min(raw_score, 0.30)`

### Hard rule 3: WAF only on attack

If:

- attack looks like WAF
- original does not

Then:

- `raw_score = min(raw_score, 0.15)`

These rules make the classifier intentionally conservative.

---

## 9. Final classification

After hard rules:

- `score = round(raw_score, 3)`

Thresholds:

- `score >= 0.75` -> `VULNERABLE`
- `0.50 <= score < 0.75` -> `SUSPICIOUS`
- `score < 0.50` -> `NOT_VULNERABLE`

Interpretation:

- `VULNERABLE`: forged replay strongly resembles authenticated behavior
- `SUSPICIOUS`: mixed evidence, worth manual review
- `NOT_VULNERABLE`: forged replay looks more like rejection than success

---

## 10. Confidence score

The module also assigns confidence:

- for `NOT_VULNERABLE`
  - `HIGH` if explicit rejection (`401/403`) or clear error semantics
  - otherwise `MEDIUM`
- for `VULNERABLE`
  - `HIGH` if at least 3 signals are strongly positive (`> 0.7`)
  - `MEDIUM` if 2 are strongly positive
  - `LOW` otherwise
- for `SUSPICIOUS`
  - always `LOW`

Important:

- confidence is not a separate model
- it is derived from the already computed rule/signal pattern

---

## 11. `score_dataframe(...)`

Function:

- `score_dataframe(attacks_df)`

Purpose:

- apply `score_attack_replay(...)` row-by-row to a pandas DataFrame

Required columns:

- `body_text`
- `status_code`
- `content_type`
- `orig_body`
- `orig_status`
- `nojwt_body`
- `nojwt_status`

Returned DataFrame:

- original columns
- plus scoring outputs such as `classification`, `score`, `confidence`,
  `signal_structure`, `signal_error`, `signal_size`, `signal_status`, and
  `notes`

This is the function used by the notebook.

---

## 12. `cross_attack_consistency(...)`

Function:

- `cross_attack_consistency(scored_df)`

Purpose:

- analyze results grouped by `(host_dir, jwt_id)`
- detect when different forged variants disagree too much

It computes, per token/group:

- number of vulnerable variants
- number of suspicious variants
- number of non-vulnerable variants
- number of non-evaluable variants
- mean score
- score standard deviation
- list of labels

Flags produced:

- `inconsistent = True` if:
  - some variants are `VULNERABLE` and others `NOT_VULNERABLE`, or
  - score standard deviation is high (`> 0.2`)
- `all_variants_suspicious = True` if all variants are suspicious only

Important:

- this helper does **not** change the original labels
- it only identifies cases that may need manual review

---

## 13. What “similar body” really means

The code does **not** simply ask:

- "is the body exactly the same?"

Instead, it asks:

- "does the forged replay look closer to the authenticated response than to
  the unauthenticated one?"

Depending on response type, “similar” means:

- JSON: similar key structure
- HTML: similar tag structure
- Text: similar text pattern
- Body size: similar response length

So two bodies can be considered similar even if:

- IDs changed
- timestamps changed
- usernames changed
- tokens or hashes changed

That is why dynamic normalization exists.

---

## 14. Practical interpretation

The scorer is a **heuristic decision system**.

It is much stronger than:

- using only HTTP `200`
- using only `resp.ok`
- using only exact body equality

But it is still not mathematical proof of vulnerability.

Best way to interpret the outputs:

- `VULNERABLE` -> strong automated evidence of bypass
- `SUSPICIOUS` -> inspect manually
- `NOT_EVALUABLE` -> no reliable conclusion
- `NOT_VULNERABLE` -> replay looks rejected

If the result is important, manual inspection of the replay bodies and endpoint
behavior is still recommended.
