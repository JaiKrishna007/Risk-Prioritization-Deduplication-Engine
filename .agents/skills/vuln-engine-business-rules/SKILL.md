---
name: vuln-engine-business-rules
description: Risk Prioritization & Deduplication Engine domain rules, scoring formulas, status transitions, and security invariants
---

# Vulnerability Statuses
Allowed: `Open`, `Confirmed`, `False Positive`, `Fixed`

# Status Transitions & Re-Ingestion Rules
- **Manual triage:** Analysts may transition any vulnerability between `Open`, `Confirmed`, `False Positive`, and `Fixed`.
- **Re-ingestion on `Open` / `Confirmed`:** Merge `sources[]` and distinct `evidence[]`, update `last_seen`, increment `occurrence_count` and `merged_duplicate_count`.
- **Re-ingestion on `False Positive`:**
  - Default: Suppress alert (do not recreate); increment `suppressed_count`.
  - **KEV / High-EPSS Override:** If `in_cisa_kev == true` OR `epss_score >= 0.50`, reset `status` to `Open`, merge sources/evidence, and increment `merged_duplicate_count` (not `suppressed_count`).
- **Re-ingestion on `Fixed` (Regression):** Automatically reopen `status` to `Open`, merge new evidence, update `last_seen`, and increment `occurrence_count` and `merged_duplicate_count`.

# Normalization & Canonicalization
- **Host:** Lowercase; map `host.docker.internal` and `127.0.0.1` to `localhost` (preserve port). If `host` query param is passed to `POST /api/ingest`, override parsed host.
- **Path:** Strip query parameters and trailing slashes; replace numeric segments and UUIDs with `{id}`.
- **Severity Enum:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.
- **Missing CVSS Fallback:** Only when numeric `cvss_score` is absent:
  - `CRITICAL` = `9.5`, `HIGH` = `7.5`, `MEDIUM` = `5.0`, `LOW` = `2.5`, `INFO` = `0.0`

# Two-Tier Deduplication
1. **Tier 1 (Exact):** `SHA-256(f"{host}|{normalized_path}|{vuln_id}")` using priority `cve_id` → `cwe_id` → `rule_id`.
2. **Tier 2 (Fuzzy Fallback):** If Tier 1 misses, match existing docs with same `(host, normalized_path)` where `rapidfuzz.fuzz.token_set_ratio(title_a, title_b) >= 85`.
3. **Rule:** Always merge duplicates; never overwrite or discard source attribution or evidence.

# Confidence Bucketing (High Recall)
Start at baseline `40`:
- `+35` if `len(sources) >= 2` (multi-scanner corroboration)
- `+15` if `evidence` is non-empty
- `-15` if `evidence` is empty AND `severity` in `{INFO, LOW}`
- `-15` if scanner reports low confidence (e.g., ZAP `Low`/`1`, Semgrep `LOW`)
- **Safety Override (applied last):** If `in_cisa_kev == true` OR `epss_score >= 0.50`, set `score = max(score, 75)`.
- Clamp to `[0, 100]` and bucket:
  - `75–100` → `Confirmed`
  - `40–74` → `Needs Review`
  - `0–39` → `Likely False Positive`

# Risk Prioritization (0–100)
`risk_score = (0.35 * CVSS_norm) + (0.30 * EPSS_norm) + (0.20 * KEV_boost) + (0.15 * Asset_Criticality)`
- `CVSS_norm`: `(cvss_score / 10.0) * 100`
- `EPSS_norm`: `epss_score * 100`
- `KEV_boost`: `100` if `in_cisa_kev` else `0`
- `Asset_Criticality`:
  - `public` + `critical` = `100`
  - `public` + `high` / `medium` = `70`
  - `public` + `low` = `40`
  - `internal` + `critical` / `high` = `40`
  - `internal` + `medium` / `low` = `15`
  - Unregistered / unknown asset = `40`

# Validation & Non-Negotiable Invariants
- **Never auto-delete alerts:** Every ingested finding must persist in MongoDB; low-confidence items go to `Likely False Positive`, never purged.
- **Offline resilience:** EPSS/KEV network failures or timeouts must fall back seamlessly to `fallback_data/`.
- **Parser fault tolerance:** Log and skip malformed individual entries; never crash an entire scan upload.
- **Supported Phase 1 tools:** `zap`, `nuclei`, `trivy`, `sarif` only.
- **Phase 1 scope lock:** Do not add auth/login, SSVC, What-If simulator, active HTTP probes, VEX expiry fields, or PDF/CSV exports until Phase 2.
