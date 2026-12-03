# ARCHITECTURE.md — Risk Prioritization & Deduplication Engine

## 1. System Overview
The **Risk Prioritization & Deduplication Engine** is a full-stack vulnerability management pipeline (Phase 1 Core MVP) that ingests heterogeneous security scanner reports, normalizes them into a unified MongoDB schema, deduplicates overlapping alerts across tools, enriches CVEs with live/offline threat intelligence, and ranks unique vulnerabilities by context-aware business risk.

## 2. Layered Architecture

```text
[OWASP ZAP JSON | Nuclei JSON/JSONL | Trivy JSON | Semgrep SARIF 2.1.0]
                                   │
                                   ▼
                 POST /api/ingest?tool=...&host=...
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. Parsers & Normalizer (parsers/* + services/normalizer.py)            │
│    normalize_scan(tool, raw_bytes, host_override) -> list[NormalizedFinding]
│    - Log & skip malformed entries; raise ValueError on invalid root     │
│    - Canonicalize host (host.docker.internal / 127.0.0.1 -> localhost)  │
│    - Strip query/trailing slash; replace numeric & UUID segments -> {id}│
│    - Standardize severity & fallback missing CVSS from severity         │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 2. Threat Intel Enrichment (services/enrichment.py)                     │
│    - Batch-query FIRST EPSS API + cache CISA KEV via httpx.AsyncClient  │
│    - Automatic fallback to fallback_data/*.json on error or timeout     │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 3. Two-Tier Deduplication & Merge (services/deduplicator.py)            │
│    - Tier 1: SHA-256(host | normalized_path | cve > cwe > rule_id)      │
│    - Tier 2: Query (host, normalized_path) -> RapidFuzz >= 85           │
│    - False Positive suppression (bypassed & reopened if KEV/EPSS >= 0.5)│
│    - Fixed regression: automatically reopened to Open                   │
│    - Additive merge: sources[], distinct evidence[], ++occurrence_count │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 4. Confidence & Risk Scoring (confidence.py + prioritizer.py)           │
│    - Confidence: 40 + 35 (multi-source) + 15 (evidence)                 │
│      - 15 (empty evidence & INFO/LOW) - 15 (scanner low confidence)     │
│      - KEV/EPSS safety override: max(score, 75) applied LAST, clamp 0-100│
│    - Risk Score: 0.35*CVSS + 0.30*EPSS + 0.20*KEV + 0.15*AssetCrit      │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │
                                   ▼
           MongoDB (vulnerabilities, assets, scan_runs) via Motor
                                   │
                                   ▼
                 Next.js App Router Dashboard (REST JSON)
```

## 3. Frozen Checkpoint 1 Contracts

### Normalizer Entrypoint (`backend/app/services/normalizer.py`)
```python
def normalize_scan(
    tool: str,
    raw_bytes: bytes,
    host_override: str | None = None,
) -> list[NormalizedFinding]: ...
```
- `tool`: `"zap" | "nuclei" | "trivy" | "sarif"`
- Raises `ValueError` on unsupported `tool` or invalid JSON/SARIF root payload.

### Severity-to-CVSS Fallback (When Scanner Omits Numeric CVSS)
- `CRITICAL` = `9.5`, `HIGH` = `7.5`, `MEDIUM` = `5.0`, `LOW` = `2.5`, `INFO` = `0.0`
- Real numeric CVSS scores reported by scanners are always preserved.

### Asset Criticality Matrix
| Exposure | Criticality | Score |
|---|---|---|
| `public` | `critical` | `100` |
| `public` | `high` / `medium` | `70` |
| `public` | `low` | `40` |
| `internal` | `critical` / `high` | `40` |
| `internal` | `medium` / `low` | `15` |
| *(unknown / unregistered)* | *(any)* | `40` |

## 4. Database Collections & Indexes (`risk_engine`)
- `vulnerabilities`: unique `fingerprint`; indexed `host`, `normalized_path`, `confidence_bucket`, `status`, `risk_score (-1)`; compound `{host: 1, normalized_path: 1}` and `{confidence_bucket: 1, risk_score: -1}`.
- `assets`: unique `host`. Startup seed registers `localhost:3000` (`public`/`critical`) and `intern-test-vm` (`internal`/`low`) only if `assets` is empty.
- `scan_runs`: unique `scan_id`.

## 5. Non-Negotiable Core Invariants
1. **Never Auto-Delete Alerts:** All findings persist in MongoDB; low-confidence findings route to `Likely False Positive`.
2. **KEV / High-EPSS Safety Override:** `in_cisa_kev == True` OR `epss_score >= 0.50` forces `confidence_score >= 75` (`Confirmed`), applied after all penalties.
3. **Merge, Never Overwrite:** Duplicates append `sources[]`, distinct `evidence[]`, increment `occurrence_count`, update `last_seen`, and recompute confidence & risk scores.
4. **Triage State Integrity:** `False Positive` suppresses re-ingestion unless KEV/EPSS override triggers (which reopens to `Open`); `Fixed` findings that reappear reopen to `Open` as regressions.
5. **Offline Fallback:** Network failures/timeouts on FIRST EPSS or CISA KEV automatically load `fallback_data/`.

---

## 6. Phase 3: Hardening, Full-Stack Containerization & CI/CD Integration
- **Scanner Health Monitoring:** On `POST /api/ingest`, if `raw_alert_count == 0` for a `(source_tool, host)` pair that previously succeeded with `> 0` alerts, return a non-blocking `health_warning` string in `IngestResponse` and display it as a warning banner in `UploadPanel`.
- **Full-Stack Containerization:** `backend/Dockerfile` (Python 3.11+ + Uvicorn) and `frontend/Dockerfile` (Next.js standalone/production build) orchestrated alongside `mongo:7` in `docker-compose.yml`, with `juice-shop` gated behind `profiles: ["demo-target"]`.
- **CI/CD Release Gate:** `.github/workflows/security-pipeline.yml` (and local `backend/scripts/simulate_cicd_gate.py`) posts Semgrep SARIF + Trivy JSON to `/api/ingest?tool=...&host=payment-api` and queries `GET /api/vulnerabilities?ssvc_decision=Act&host=payment-api` (exiting `1` if `len > 0`).
- **Demo Reset (`backend/scripts/reset_demo.py`):** Clears `vulnerabilities` and `scan_runs` and seeds `localhost:3000` (`public`/`critical`), `payment-api` (`public`/`critical`), and `intern-test-vm` (`internal`/`low`).

## 7. Phase 4: Continuous Re-Scoring, BOD 26-04 Auditability, OpenVEX & Remediation Assistant
- **Continuous Re-Scoring & Escalation Audit Trail:** `APScheduler` (`AsyncIOScheduler` with `max_instances=1`, `coalesce=True`) periodically runs `rescore_all_vulnerabilities(db)`. Any SSVC tier change appends an immutable `TierChangeEvent` to `tier_history[]`. `POST /api/simulate/threat-spike` injects an in-memory threat override (`DELETE /api/simulate/threat-spike` resets overrides) to demonstrate live `Track → Act` escalation and `False Positive` reopening.
- **4-Variable BOD 26-04 SSVC & `decision_snapshot`:** `prioritizer.py` evaluates Exposure, Exploitation, Automatability (`fallback_data/vulnrichment_snapshot.json`), and Technical Impact (`total` / `partial`), storing an immutable `decision_snapshot` and `sla_due_at` (`first_seen + sla_days`).
- **OpenVEX v0.2.0 Export (`GET /api/export/openvex`):** Emits OpenVEX statements from triaged vulnerabilities (`not_affected`, `fixed`, `affected`, `under_investigation`), including `justification` strictly when `status == "not_affected"`.
- **Developer Remediation Assistant (`POST /api/vulnerabilities/{id}/remediation-brief`):** Generates a structured Root Cause, Merged Evidence Summary, Fix Steps, and Verification Checklist using `GEMINI_API_KEY`/`OPENAI_API_KEY` when configured, or a deterministic offline template fallback otherwise.
- **5-Route Enterprise Frontend (`frontend/src/app/`):** Persistent dark-mode `AppShell` + `ConsoleContext` (`refreshMetrics()`) serving `/` (Overview), `/vulnerabilities` (URL-synced Findings Queue), `/vulnerabilities/[id]` (Deep-linkable Detail & Audit), `/ingest` (Upload + `GET /api/scan-runs` History), and `/assets` (Inventory, What-If/Threat Spike Simulator, OpenVEX/CSV/Printable PDF Exports).

## 8. Future Scope (Documentation Only — Not Implemented)
1. **Code Reachability Analysis:** Static call-graph analysis to verify whether vulnerable library functions are reachable from application entrypoints.
2. **Attack Path & Blast Radius Graphs:** Graph modeling of IAM roles, network routes, and assets to detect chained toxic combinations.
3. **Kafka/SQS Distributed Queueing:** Event-driven ingestion queues for horizontal multi-worker scaling.
4. **Bidirectional SOAR (Jira/Slack) Sync:** Automated ticket creation and two-way status synchronization.
