# IMPLEMENTATION_PLAN.md — Phased Development Roadmap

## Phase 0: Environment, Contracts & Demo Data Setup
- **Owner:** Main Orchestrator
- **Tasks:**
  1. Create `.agents/agents/` custom subagent definitions (`scanner-parser-engineer`, `backend-core-engineer`, `frontend-ui-engineer`, `qa-security-verifier`).
  2. Author `ARCHITECTURE.md` and `IMPLEMENTATION_PLAN.md`.
  3. Configure `docker-compose.yml` (`mongo:7` + `bkimminich/juice-shop`), `backend/requirements.txt`, and `frontend/package.json` + Next.js/Tailwind config.
  4. Implement `backend/app/config.py`, `backend/app/db.py`, and freeze Checkpoint 1 Pydantic models (`backend/app/models/*.py`).
- **Completion Criteria:** Dependencies installed, MongoDB container healthy, and Checkpoint 1 contracts frozen.

## Phase 1: Core MVP (Parallel Execution)
Once Checkpoint 1 (`models/*.py` + `normalize_scan` signature) is frozen, execute in parallel:
- **`scanner-parser-engineer`:** `BaseParser` + `ZapParser`, `NucleiParser`, `TrivyParser`, `SarifParser`, `services/normalizer.py`, `fallback_data/*.json`, and aligned `sample_scans/*`.
- **`backend-core-engineer`:** `services/{enrichment,deduplicator,confidence,prioritizer,metrics}.py` and `routes/{ingest,vulnerabilities,assets,metrics}.py`.
- **`frontend-ui-engineer`:** `src/lib/{types,api}.ts`, `KpiBar`, `UploadPanel`, `BucketTabs`, `VulnTable`, `DetailModal`, and `src/app/page.tsx`.
- **Main Orchestrator:** Wire `backend/app/main.py` (CORS, lifespan indexes, startup asset seed) and coordinate integration checkpoints.

## Phase 1 Verification (`qa-security-verifier` + Orchestrator)
- Isolated `pytest` suite (`risk_engine_test` / `mongomock-motor`, never touching demo DB `risk_engine`):
  1. Path canonicalization (`host.docker.internal`/`127.0.0.1`, `{id}` tokens) & Tier-1 SHA-256 deduplication.
  2. Tier-2 `rapidfuzz` matching & non-destructive merge.
  3. Confidence scoring (`-15` passive penalties) & KEV/EPSS `>= 75` override applied last.
  4. Risk score calculation across all 6 Asset Criticality combinations + CVSS fallback.
  5. All 4 parsers, malformed entry resilience, offline fallback, `False Positive` suppression/override, and `Fixed` regression reopen.
  6. FastAPI endpoint integration tests.
- Frontend checks: `npx tsc --noEmit`, `npm run build`, and live browser E2E flow.

## Phase 2: Demo Enhancers & Bonus Features (Post-MVP, After Phase 1 Sign-Off)
1. Live "What-If" Asset Simulator (`PATCH /api/assets/{host}`, `POST /api/rescore`, `WhatIfPanel`, Asset Management UI).
2. `score_breakdown`, SSVC decision tree (`Act`/`Attend`/`Track*`/`Track`), SLA deadlines, and `ScoreDrawer`.
3. VEX-style expiring suppressions (`PATCH /api/vulnerabilities/{id}/triage`) and safe read-only `httpx` HTTP probes.
4. Labeled evaluation dataset & confusion-matrix view, exports (PDF/CSV/GitHub), and one-click "Load Demo Scans".

---

## Phase 3: Hardening, Stress-Testing, Demo Ops & CI/CD Integration
- **Step 0 (Orchestrator):** Update `AGENTS.md`, `ARCHITECTURE.md`, and `IMPLEMENTATION_PLAN.md` with Phase 3 & Future Scope (Docs Only). Keep `PROJECT_HANDOFF.md` untouched.
- **Step 1 (`backend-core-engineer` + `frontend-ui-engineer` + `qa-security-verifier`):**
  - Verify MongoDB indexes & batched EPSS enrichment.
  - Implement non-blocking Scanner Health Warning (`health_warning` in `IngestResponse` + `UploadPanel` banner when `raw_alert_count == 0` after prior findings).
  - Support `ssvc_decision` filter on `GET /api/vulnerabilities` (for CI/CD Release Gate queries).
  - Add `backend/tests/test_stress_and_hardening.py` (2,000+ synthetic alerts, 70% duplicates / 30% unique; adversarial/malformed inputs returning `400`/`422` never `500`; offline EPSS/KEV fallback).
- **Step 2 (`backend-core-engineer` + Orchestrator + `playwright-e2e-verifier`):**
  - `backend/scripts/reset_demo.py` (clears `vulnerabilities` & `scan_runs`, seeds `localhost:3000`, `payment-api`, `intern-test-vm`).
  - `backend/Dockerfile`, `frontend/Dockerfile`, and full-stack `docker-compose.yml` (`juice-shop` under `profiles: ["demo-target"]`).
  - Playwright MCP E2E smoke check.
- **Step 3 (Orchestrator + `backend-core-engineer`):**
  - `.github/workflows/security-pipeline.yml` (Semgrep SARIF + Trivy JSON → `/api/ingest` → Release Gate on `ssvc_decision=Act`).
  - `backend/scripts/simulate_cicd_gate.py` (offline CLI gate simulator against `http://localhost:8000`).
- **Step 4 (Orchestrator):** Final `ARCHITECTURE.md` & `README.md` updates with Phase 3 usage and Future Scope (docs only), plus full `pytest -v`, `npx tsc --noEmit`, and `npm run build` verification.

---

## Phase 4: Continuous Re-Scoring, BOD 26-04 Auditability, OpenVEX & Remediation Assistant (`phase-4-enterprise`)
- **Step 0 (Orchestrator):** Create `phase-4-enterprise` branch, update `AGENTS.md`, `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `backend/requirements.txt` (`apscheduler`), and `backend/app/config.py`.
- **Step 1 (Continuous Re-Scoring & Escalation Trail):** `TierChangeEvent` + `tier_history[]`, `APScheduler` (`max_instances=1`, `coalesce=True`), `POST/DELETE /api/simulate/threat-spike`, and dashboard Threat Spike Simulator + Auto-Escalation Banner.
- **Step 2 (4-Variable BOD 26-04 SSVC & SLA UI):** `fallback_data/vulnrichment_snapshot.json`, 4-variable SSVC + `decision_snapshot` + `sla_due_at`, SLA Countdown Badges on unresolved rows (`Open`/`Confirmed`), SSVC Tier Distribution, and `decision_snapshot` / `tier_history[]` in `ScoreDrawer`.
- **Step 3 (OpenVEX Export & Remediation Assistant):** `vex_justification` on triage, `GET /api/export/openvex` (`justification` only for `not_affected`), `POST /api/vulnerabilities/{id}/remediation-brief` (optional LLM + deterministic offline fallback), and UI controls.
- **Step 4 (Verification & Docs):** `backend/tests/test_phase4_enterprise.py`, full `pytest -v`, `npx tsc --noEmit`, `npm run build`, Playwright MCP E2E check, and `README.md` update.
