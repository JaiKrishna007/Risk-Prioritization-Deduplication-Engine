# AGENTS.md — Risk Prioritization & Deduplication Engine (Phase 1: Core MVP)

## 1. Project Scope
This repository implements the **Phase 1 Core MVP** of a Vulnerability Risk Prioritization and Deduplication Engine.

### Core Must-Haves (In Scope)
1. **Multi-Scanner Ingestion API:** Accept raw reports from OWASP ZAP, Nuclei, Trivy, and Semgrep (SARIF 2.1.0).
2. **Unified Schema Normalizer:** Convert tool-specific JSON/SARIF fields into one standard MongoDB schema.
3. **Two-Tier Deduplication Engine:** Merge duplicates via exact SHA-256 fingerprinting and `rapidfuzz` fuzzy matching while preserving all source tools and evidence.
4. **Context-Aware Risk Prioritization:** Rank unique vulnerabilities (0–100) using CVSS, EPSS, CISA KEV, and asset criticality.
5. **High-Recall Confidence Bucketing:** Route findings into `Confirmed`, `Needs Review`, or `Likely False Positive` without ever deleting alerts.
6. **Interactive Remediation Dashboard:** Next.js UI displaying KPIs, file upload, bucket tabs, ranked table, detail view, and triage status updates.

### Deferred to Phase 2 (Do NOT Implement Yet)
Do not add the following until Phase 1 is complete and verified:
- SSVC decision trees and SLA patch deadlines
- Live "What-If" asset simulation toggles
- Safe active HTTP verification probes (`httpx` live checks)
- VEX-style expiring suppressions
- PDF/CSV/GitHub Issue exports
- Labeled confusion-matrix / Recall evaluation views

---

## 2. Tech Stack
- **Backend:** Python 3.11+, FastAPI, Pydantic v2, Motor (async MongoDB), `httpx` (for EPSS/KEV APIs only), `rapidfuzz`
- **Database:** MongoDB
- **Frontend:** Next.js (App Router, TypeScript), Tailwind CSS
- **Threat Intelligence Feeds:**
  - FIRST EPSS API: `https://api.first.org/data/v1/epss`
  - CISA KEV Catalog: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Local Demo Target & Scanners:** Docker, OWASP Juice Shop (`bkimminich/juice-shop`), OWASP ZAP, Nuclei, Trivy, Semgrep

---

## 3. Repository Structure
Keep business logic inside `backend/app/services/` and parsers inside `backend/app/parsers/`. Keep routes thin.

```text
.
├── AGENTS.md
├── docker-compose.yml              # MongoDB + OWASP Juice Shop
├── backend/
│   ├── app/
│   │   ├── main.py                 # FastAPI app & CORS setup
│   │   ├── config.py               # Env vars & scoring weights
│   │   ├── db.py                   # Motor MongoDB connection & indexes
│   │   ├── models/
│   │   │   ├── vulnerability.py    # Unified vulnerability & triage schemas
│   │   │   ├── asset.py            # Asset exposure & criticality schema
│   │   │   └── scan_run.py         # Scan ingestion audit log schema
│   │   ├── parsers/
│   │   │   ├── base.py             # Abstract BaseParser
│   │   │   ├── zap.py              # OWASP ZAP JSON parser
│   │   │   ├── nuclei.py           # Nuclei JSON/JSONL parser
│   │   │   ├── trivy.py            # Trivy JSON parser
│   │   │   └── sarif.py            # SARIF 2.1.0 parser (Semgrep)
│   │   ├── services/
│   │   │   ├── normalizer.py       # Path canonicalization & parser router
│   │   │   ├── deduplicator.py     # SHA-256 + RapidFuzz merge engine
│   │   │   ├── enrichment.py       # EPSS + CISA KEV client with offline fallback
│   │   │   ├── confidence.py       # Confidence score & bucket assignment
│   │   │   ├── prioritizer.py      # 0–100 Risk Score calculation
│   │   │   └── metrics.py          # Dashboard KPI aggregations
│   │   └── routes/
│   │       ├── ingest.py           # POST /api/ingest
│   │       ├── vulnerabilities.py  # GET list/detail, PATCH status
│   │       ├── assets.py           # GET/POST assets
│   │       └── metrics.py          # GET /api/metrics
│   ├── tests/                      # Pytest unit tests
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── app/                    # Next.js App Router pages
│   │   ├── components/             # KpiBar, UploadPanel, BucketTabs, VulnTable, DetailModal
│   │   └── lib/                    # Typed API client
│   └── package.json
├── fallback_data/
│   ├── cisa_kev_snapshot.json      # Local fallback copy of CISA KEV
│   └── epss_snapshot.json          # Local fallback EPSS scores
└── sample_scans/
    ├── zap_report.json
    ├── nuclei_report.json
    ├── trivy_report.json
    └── semgrep_report.sarif
```

---

## 4. Non-Negotiable Core Invariants
1. **Never Auto-Delete Alerts:** Every ingested finding must be persisted in MongoDB. Low-confidence findings go to the `Likely False Positive` bucket; never drop them.
2. **KEV / High-EPSS Safety Override:** If `in_cisa_kev == True` OR `epss_score >= 0.50`, force `confidence_score >= 75` (`Confirmed`) so critical real threats can never be buried.
3. **Merge, Never Overwrite Duplicates:** When merging a duplicate, append new tool names to `sources[]`, append distinct `evidence[]`, increment `occurrence_count`, and update `last_seen`.
4. **Respect Existing False Positive Triage:** If an incoming alert matches a fingerprint whose `status` is already `False Positive`, suppress it (do not recreate it) unless the KEV/EPSS override triggers.
5. **Offline Fallback:** If EPSS or CISA KEV API calls fail or time out, automatically load from `fallback_data/`.

---

## 5. Core Pipeline Logic

### 5.1 Normalization (`services/normalizer.py`)
- Lowercase `host`.
- Strip URL query parameters and trailing slashes.
- Replace numeric path segments and UUIDs with `{id}` (e.g., `/api/users/42` -> `/api/users/{id}`).
- Standardize severities to: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.

### 5.2 Two-Tier Deduplication (`services/deduplicator.py`)
1. **Tier 1 (Exact Fingerprint):**
   - `fingerprint = SHA256(f"{host}|{normalized_path}|{vuln_id}")` (`cve_id` > `cwe_id` > `rule_id`).
   - Look up `fingerprint` in MongoDB.
2. **Tier 2 (Fuzzy Fallback):**
   - If Tier 1 misses, query existing documents with the same `host` and `normalized_path`.
   - Compare titles using `rapidfuzz.fuzz.token_set_ratio`; merge if similarity `>= 85`.

### 5.3 Confidence Bucketing (`services/confidence.py`)
- Baseline: `40`
- Multi-scanner corroboration (`len(sources) >= 2`): `+35`
- Concrete evidence present (non-empty `evidence`): `+15`
- Safety override: If `in_cisa_kev` or `epss_score >= 0.50`, `score = max(score, 75)`.
- Clamp to `[0, 100]` and assign bucket:
  - `75–100`: `Confirmed`
  - `40–74`: `Needs Review`
  - `0–39`: `Likely False Positive`

### 5.4 Risk Prioritization (`services/prioritizer.py`)
Compute a 0–100 score:
$$\text{Risk Score} = (0.35 \times \text{CVSS}_{\text{norm}}) + (0.30 \times \text{EPSS}_{\text{norm}}) + (0.20 \times \text{KEV Boost}) + (0.15 \times \text{Asset Criticality})$$

- `CVSS_norm`: `(cvss_score / 10.0) * 100`
- `EPSS_norm`: `epss_score * 100`
- `KEV Boost`: `100` if `in_cisa_kev` else `0`
- `Asset Criticality`: `100` (`public` + `critical`), `70` (`public` + `high`/`medium`), `40` (`internal` + `critical`/`high`), `15` (`internal` + `medium`/`low` or unknown default `40`)

---

## 6. MongoDB Collections

### `vulnerabilities`
- `fingerprint` (string, unique index)
- `host` (string, indexed), `normalized_path` (string, indexed), `raw_endpoint` (string)
- `cve_id` (string | null), `cwe_id` (string | null), `title` (string), `description` (string)
- `severity` (`CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`)
- `cvss_score` (float), `epss_score` (float), `in_cisa_kev` (bool)
- `risk_score` (float, 0–100)
- `confidence_score` (int, 0–100), `confidence_bucket` (`Confirmed` | `Needs Review` | `Likely False Positive`)
- `sources` (list[string]), `evidence` (list[string]), `occurrence_count` (int)
- `status` (`Open` | `Confirmed` | `False Positive` | `Fixed`)
- `first_seen` (datetime), `last_seen` (datetime)

### `assets`
- `host` (string, unique index)
- `name` (string)
- `exposure` (`public` | `internal`)
- `criticality` (`critical` | `high` | `medium` | `low`)

### `scan_runs`
- `scan_id` (string), `source_tool` (string), `ingested_at` (datetime)
- `raw_alert_count` (int), `new_unique_count` (int), `merged_duplicate_count` (int), `suppressed_count` (int)
- `status` (`success` | `failed`)

---

## 7. Core API Contract (FastAPI)
- `POST /api/ingest?tool={zap|nuclei|trivy|sarif}` — Multipart file upload; runs full pipeline and returns `{raw_alert_count, new_unique_count, merged_duplicate_count, suppressed_count}`.
- `GET /api/vulnerabilities` — Query params: `confidence_bucket`, `status`, `host`. Sorted by `risk_score` descending.
- `GET /api/vulnerabilities/{id}` — Returns full vulnerability document with `sources[]` and `evidence[]`.
- `PATCH /api/vulnerabilities/{id}/status` — Body: `{"status": "Open" | "Confirmed" | "False Positive" | "Fixed"}`.
- `GET /api/assets` & `POST /api/assets` — Lists or registers assets with exposure/criticality.
- `GET /api/metrics` — Returns `{total_raw_alerts, total_unique, noise_reduction_pct, bucket_counts}`.

---

## 8. Core Frontend Requirements (Next.js App Router Multi-Page Console)
- **Dark-Mode Enterprise `AppShell`:** Persistent left sidebar + responsive mobile drawer, top context bar with breadcrumb, quick Threat Spike shortcut, global Auto-Escalation Alert Banner, and `ConsoleContext` (`refreshMetrics()` for instant sidebar badge sync).
- **5 Dedicated Routes:**
  1. `/` — **Overview:** `KpiBar` + SSVC Tier Distribution, Priority Action Spotlight (top 5 `Act` findings), and `EvalMetricsCard`.
  2. `/vulnerabilities` — **Findings Queue:** URL-synced filters (`confidence_bucket`, `ssvc_decision`, `status`, `host`, search), `BucketTabs` (`Confirmed`, `Needs Review`, `Likely False Positive`), and `VulnTable` with SLA badges & inline status updates.
  3. `/vulnerabilities/[id]` — **Finding Detail & Audit Page:** Deep-linkable view (with graceful `404` "Finding Not Found" state), merged sources/evidence, BOD 26-04 Decision Snapshot, `tier_history[]` audit trail, Triage & OpenVEX controls, Active HTTP Probe, and Developer Remediation Assistant.
  4. `/ingest` — **Scans & Ingestion:** `UploadPanel`, Load Demo Scans, Scanner Health Warning Banner, and Recent Ingestion History (`GET /api/scan-runs`).
  5. `/assets` — **Assets, Simulator & Exports:** Asset Inventory + Register Asset form, `WhatIfPanel` + Threat Spike Simulator (with Reset Overrides), and Compliance Exports (OpenVEX v0.2.0 JSON, CSV, GitHub Issue, Printable PDF).

---

## 9. Common Commands

### Infrastructure
```bash
docker compose up -d
```

### Backend
```bash
cd backend
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Tests
```bash
cd backend
pytest -v
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

---

## 10. Agent Coding Guidelines
- **Strict Typing:** Use Pydantic v2 models in FastAPI and TypeScript interfaces in Next.js.
- **Async Only:** Use `async`/`await` with Motor and `httpx.AsyncClient` inside FastAPI routes/services.
- **Modular Parsers:** Every scanner parser must inherit from `BaseParser` and return a list of normalized finding models.
- **Mandatory Core Tests:** Write `pytest` unit tests for:
  1. Path canonicalization & Tier-1 SHA-256 deduplication
  2. Tier-2 fuzzy matching & source/evidence merging
  3. Confidence scoring & KEV/EPSS override guardrail
  4. Risk score calculation across different asset criticalities
- **Do Not:** Hardcode absolute paths, silently swallow parser errors, or add auth/login boilerplate.

---

## 11. Phase 3 Scope (Build Now — Hardening, Demo Ops & CI/CD)
- **Performance & Volume Hardening:** Verify MongoDB indexes (`fingerprint` unique, `(host, normalized_path)` compound), batched EPSS lookups, and a 2,000+ alert stress test (`backend/tests/test_stress_and_hardening.py`).
- **Adversarial & Offline Hardening:** Clean `400`/`422` responses (never `500`) on truncated JSON, empty uploads, mismatched tool/file formats, missing fields, and simulated EPSS/KEV network failures.
- **Scanner Health Warning:** Surface a non-blocking warning in `IngestResponse` and the frontend UI when a scan returns `0` raw alerts for a `(source_tool, host)` pair that previously reported findings.
- **Demo Operations & Full-Stack Containerization:**
  - `backend/scripts/reset_demo.py` (clears `vulnerabilities` & `scan_runs`, seeds `localhost:3000`, `payment-api`, `intern-test-vm`).
  - `backend/Dockerfile`, `frontend/Dockerfile`, and full-stack `docker-compose.yml` (`juice-shop` under `profiles: ["demo-target"]`).
- **Live CI/CD Webhook & Release Gate:**
  - `.github/workflows/security-pipeline.yml` (Semgrep SARIF + Trivy JSON → `POST /api/ingest` → Release Gate failing on `ssvc_decision=Act` findings).
  - `backend/scripts/simulate_cicd_gate.py` (offline CLI simulator against `http://localhost:8000`).

---

## 12. Phase 4 Scope (Build Now — Continuous Re-Scoring, BOD 26-04 Auditability, OpenVEX & Remediation Assistant)
- **Continuous Re-Scoring & Escalation Audit Trail:**
  - Immutable `tier_history[]` (`TierChangeEvent`) tracking `ssvc_decision` & `risk_score` transitions.
  - `APScheduler` (`AsyncIOScheduler`, `max_instances=1`, `coalesce=True`) wired into FastAPI lifespan (disabled during `pytest`).
  - `POST /api/simulate/threat-spike` & `DELETE /api/simulate/threat-spike` for live/resettable threat escalation demos + dashboard Auto-Escalation Alert Banner.
- **Full CISA BOD 26-04 & SSVC Decision Auditability:**
  - 4-variable SSVC evaluation (Exposure, Exploitation, Automatability via `fallback_data/vulnrichment_snapshot.json`, Technical Impact) storing `decision_snapshot` and `sla_due_at`.
  - Live SLA Countdown Badges on unresolved (`Open` / `Confirmed`) rows, SSVC Tier Distribution breakdown, and `decision_snapshot` / `tier_history[]` viewer in `ScoreDrawer`.
- **OpenVEX Export & Developer Remediation Assistant:**
  - Optional `vex_justification` enum on `PATCH /api/vulnerabilities/{id}/triage` and `GET /api/export/openvex` emitting valid **OpenVEX v0.2.0** JSON (`justification` included only when `status == "not_affected"`).
  - `POST /api/vulnerabilities/{id}/remediation-brief` with optional `GEMINI_API_KEY` / `OPENAI_API_KEY` and deterministic offline template fallback.

### Future Scope (Documentation Only — Do NOT Implement)
Do **not** write application code for:
1. Code Reachability Analysis (static call-graph verification)
2. Attack Path & Blast Radius Graphs
3. Kafka/SQS Distributed Queueing
4. Bidirectional SOAR (Jira/Slack) Sync
