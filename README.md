# Risk Prioritization & Deduplication Engine

A full-stack vulnerability management pipeline that ingests noisy, overlapping reports from multiple security scanners, normalizes and deduplicates findings via a two-tier matching engine, enriches CVEs with FIRST EPSS and CISA KEV threat intelligence (with offline fallback), and ranks unique vulnerabilities by context-aware business risk.

## Key Capabilities

### Phase 1 — Core MVP
- **Multi-Scanner Ingestion (`POST /api/ingest`):** Supports OWASP ZAP (JSON), Nuclei (JSON/JSONL), Trivy (JSON), and Semgrep (SARIF 2.1.0) with fault-tolerant per-alert parsing.
- **Normalization & Canonicalization:** Maps `host.docker.internal` / `127.0.0.1` → `localhost`, strips query/trailing slashes, replaces numeric IDs & UUIDs with `{id}`, and standardizes severities (`CRITICAL | HIGH | MEDIUM | LOW | INFO`).
- **Two-Tier Deduplication:** Tier 1 exact `SHA-256(host|normalized_path|vuln_id)` + Tier 2 `rapidfuzz` (`token_set_ratio >= 85`) fuzzy merge, preserving all `sources[]`, distinct `evidence[]`, and `occurrence_count`.
- **High-Recall Confidence Bucketing:** Routes findings into `Confirmed` (`75–100`), `Needs Review` (`40–74`), and `Likely False Positive` (`0–39`) without ever auto-deleting alerts. Enforces a mandatory KEV / High-EPSS (`>= 0.50`) override (`>= 75`).
- **Context-Aware Risk Score (0–100):** `0.35 * CVSS_norm + 0.30 * EPSS_norm + 0.20 * KEV_boost + 0.15 * Asset_Criticality`.
- **Offline Fallback:** Automatically loads `fallback_data/cisa_kev_snapshot.json` and `fallback_data/epss_snapshot.json` if outbound network calls fail or time out.

### Phase 2 — Demo & Decision Enhancements
- **Live "What-If" Asset Simulator:** `PATCH /api/assets/{host}` and `POST /api/rescore` recalculate risk scores and SSVC decisions immediately when asset exposure/criticality changes.
- **Explainable Scoring & CISA SSVC:** Per-factor `score_breakdown` bars and SSVC decisions (`Act` 3d, `Attend` 14d, `Track*` 30d, `Track` 60d).
- **VEX Expiring Suppressions:** `PATCH /api/vulnerabilities/{id}/triage` requires justification for `False Positive` and auto-reopens after 30 days (or immediately on KEV/EPSS override).
- **Safe Read-Only Active HTTP Verification:** `POST /api/vulnerabilities/{id}/verify` issues non-destructive `HEAD`/`GET` probes (`+20` confirmed, `-25` disproved, `0` inconclusive).
- **Evaluation, Demo Loader & Exports:** `POST /api/demo/load`, `GET /api/metrics/evaluation`, and `GET /api/vulnerabilities/export?format=csv|github`.

---

## Quick Start

### 1. Start MongoDB
```powershell
docker compose up -d mongo
```

### 2. Start Backend (`http://localhost:8000`)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
Swagger API docs: http://localhost:8000/docs

### 3. Start Frontend (`http://localhost:3000`)
```powershell
cd frontend
npm install
npm run dev
```
Dashboard: http://localhost:3000

### 4. Run Automated Tests
```powershell
# Backend unit & integration tests (uses isolated mongomock-motor DB)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend typecheck & production build
cd frontend
npx tsc --noEmit
npm run build
```

---

## Live Demo Walkthrough
1. Open http://localhost:3000 and expand **What-If & Demo Controls**.
2. Click **Load Demo Scans** to ingest all 4 reports in `sample_scans/` (`zap_report.json`, `nuclei_report.json`, `trivy_report.json`, `semgrep_report.sarif`).
3. Inspect the **KPI Bar** (noise reduction %) and **Confirmed** tab to see `OWASP ZAP` + `Nuclei` merged findings and KEV-prioritized CVEs.
4. Click any row to open the **Detail Modal** with `ScoreDrawer` breakdown, SSVC SLA, combined `evidence[]`, **Verify HTTP (Read-Only)**, and VEX suppression controls.
5. In **What-If & Demo Controls**, switch `intern-test-vm` from `internal / low` to `public / critical`, click **Apply & Re-Score**, and watch `CVE-2023-38545` jump in Risk Score and SSVC priority live.

---

## Phase 3 — Hardening, Demo Ops & CI/CD Integration

### Full-Stack Docker Launch
```powershell
# Start MongoDB + FastAPI (:8000) + Next.js (:3000)
docker compose up --build

# Optionally include OWASP Juice Shop (:3001) as a demo scan target
docker compose --profile demo-target up --build
```

### 1-Command Demo Reset
Clears `vulnerabilities` and `scan_runs` and seeds `localhost:3000`, `payment-api`, and `intern-test-vm`:
```powershell
cd backend
.\.venv\Scripts\python.exe scripts/reset_demo.py
```

### Stress & Hardening Tests (2,100+ Alerts + Adversarial Inputs)
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v tests/test_stress_and_hardening.py
```

### CI/CD Release Gate (GitHub Actions & Local Simulator)
- **GitHub Actions:** [.github/workflows/security-pipeline.yml](.github/workflows/security-pipeline.yml) runs Semgrep (SARIF) and Trivy (JSON) on push to `main`, posts reports to `INGEST_API_URL` (e.g., exposed via `cloudflared tunnel --url http://localhost:8000`), and fails with exit code `1` if active (`Open`/`Confirmed`) `SSVC = Act` findings exist on `payment-api`.
- **Offline Local Simulator:**
  ```powershell
  cd backend
  .\.venv\Scripts\python.exe scripts/simulate_cicd_gate.py --api-url http://localhost:8000 --host payment-api
  ```

---

## Phase 4 — Continuous Re-Scoring, BOD 26-04 Auditability, OpenVEX & Remediation Assistant
- **Continuous Re-Scoring & Escalation Audit Trail:** `APScheduler` (`max_instances=1`, `coalesce=True`) periodically re-evaluates findings against EPSS/KEV (`ENABLE_SCHEDULER=true`, `RESCORE_INTERVAL_MINUTES=60`). Tier changes append immutable events to `tier_history[]`.
- **Threat-Feed Spike Simulator (`POST / DELETE /api/simulate/threat-spike`):** Trigger a live KEV/EPSS spike from **What-If & Demo Controls** to watch a dormant CVE jump to `Act` (and reopen if suppressed), then click **Reset Overrides** to restore cleanly.
- **Full CISA BOD 26-04 SSVC & SLA Countdowns:** Evaluates Exposure, Exploitation, Automatability (`fallback_data/vulnrichment_snapshot.json`), and Technical Impact, storing `decision_snapshot` and `sla_due_at`, with live SLA countdown badges on unresolved rows (`Open` / `Confirmed`) and SSVC Tier Distribution in the KPI bar.
- **OpenVEX v0.2.0 Export (`GET /api/export/openvex`):** Emits standards-compliant OpenVEX JSON (`justification` included strictly for `not_affected` statements).
- **Developer Remediation Assistant (`POST /api/vulnerabilities/{id}/remediation-brief`):** Generates a copy-paste developer fix brief inside `DetailModal`, using optional `GEMINI_API_KEY` / `OPENAI_API_KEY` or a deterministic offline template fallback.

---

## Future Scope (Architecture Roadmap — Not Yet Implemented)
1. **Code Reachability Analysis:** Static call-graph analysis to verify whether vulnerable open-source library functions are actually invoked by application entrypoints.
2. **Attack Path & Blast Radius Graphs:** Graph modeling of IAM roles, network routes, and assets to detect chained toxic combinations.
3. **Kafka/SQS Distributed Queueing:** Event-driven ingestion queues for horizontal multi-worker scaling.
4. **Bidirectional SOAR (Jira/Slack) Sync:** Automated ticket creation and two-way status synchronization.
