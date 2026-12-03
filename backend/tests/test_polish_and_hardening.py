"""Regression and hardening tests for Phase 3/4/multi-page-console polish."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from app.services.metrics import compute_metrics
from app.services.normalizer import normalize_scan

SAMPLE_SCANS_DIR = Path(__file__).resolve().parents[2] / "sample_scans"


@pytest.mark.asyncio
async def test_healthz_and_readyz_endpoints(async_client: httpx.AsyncClient) -> None:
    """Verify /healthz and /readyz return 200 with expected status payloads."""
    health_resp = await async_client.get("/healthz")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "alive"}

    ready_resp = await async_client.get("/readyz")
    assert ready_resp.status_code == 200
    assert ready_resp.json() == {"status": "ready"}


@pytest.mark.asyncio
async def test_ingest_rejects_payload_over_25mb(async_client: httpx.AsyncClient) -> None:
    """Verify POST /api/ingest returns 413 when upload exceeds 25 MB."""
    oversized_payload = b"{" + (b" " * (25 * 1024 * 1024 + 10)) + b"}"
    resp = await async_client.post(
        "/api/ingest",
        params={"tool": "zap"},
        files={"file": ("huge.json", oversized_payload, "application/json")},
    )
    assert resp.status_code == 413
    assert "25 MB" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_pagination_headers_and_scan_run_metadata(
    async_client: httpx.AsyncClient,
) -> None:
    """Verify limit/offset pagination, X-Total-Count, and scan_run UTC/metadata fields."""
    zap_bytes = (SAMPLE_SCANS_DIR / "zap_report.json").read_bytes()
    nuclei_bytes = (SAMPLE_SCANS_DIR / "nuclei_report.json").read_bytes()

    r1 = await async_client.post(
        "/api/ingest",
        params={"tool": "zap"},
        files={"file": ("zap_report.json", zap_bytes, "application/json")},
    )
    assert r1.status_code == 200

    r2 = await async_client.post(
        "/api/ingest",
        params={"tool": "nuclei"},
        files={"file": ("nuclei_report.json", nuclei_bytes, "application/json")},
    )
    assert r2.status_code == 200

    vuln_resp = await async_client.get(
        "/api/vulnerabilities", params={"limit": 1, "offset": 0}
    )
    assert vuln_resp.status_code == 200
    assert "X-Total-Count" in vuln_resp.headers
    total_vulns = int(vuln_resp.headers["X-Total-Count"])
    assert total_vulns > 1
    vulns = vuln_resp.json()
    assert isinstance(vulns, list)
    assert len(vulns) == 1

    runs_resp = await async_client.get(
        "/api/scan-runs", params={"limit": 1, "offset": 0, "tool": "zap"}
    )
    assert runs_resp.status_code == 200
    assert "X-Total-Count" in runs_resp.headers
    assert int(runs_resp.headers["X-Total-Count"]) == 1
    runs = runs_resp.json()
    assert isinstance(runs, list)
    assert len(runs) == 1

    run = runs[0]
    assert run["source_tool"] == "zap"
    assert run["filename"] == "zap_report.json"
    assert "target_host" in run and run["target_host"]
    assert isinstance(run["ingested_at"], str)
    assert run["ingested_at"].endswith("Z")


@pytest.mark.asyncio
async def test_noise_reduction_pct_standard_rounding(test_db) -> None:
    """Verify noise_reduction_pct uses standard round(..., 1) (85 -> 15 = 82.4)."""
    await test_db["scan_runs"].insert_one(
        {
            "scan_id": "scan-rounding-1",
            "source_tool": "zap",
            "ingested_at": datetime.now(timezone.utc),
            "raw_alert_count": 85,
            "new_unique_count": 15,
            "merged_duplicate_count": 70,
            "suppressed_count": 0,
            "status": "success",
        }
    )
    docs = [
        {
            "fingerprint": f"fp-{i}",
            "confidence_bucket": "Confirmed",
            "ssvc_decision": "Act",
        }
        for i in range(15)
    ]
    await test_db["vulnerabilities"].insert_many(docs)

    metrics = await compute_metrics(test_db)
    assert metrics.total_raw_alerts == 85
    assert metrics.total_unique == 15
    assert metrics.noise_reduction_pct == 82.4


def test_zap_reflected_xss_normalizes_to_cwe_79() -> None:
    """Verify Cross Site Scripting (Reflected) in sample ZAP report maps to CWE-79."""
    zap_bytes = (SAMPLE_SCANS_DIR / "zap_report.json").read_bytes()
    findings = normalize_scan("zap", zap_bytes)
    xss_findings = [
        f for f in findings if "Cross Site Scripting (Reflected)" in f.title
    ]
    assert len(xss_findings) >= 1
    assert all(f.cwe_id == "CWE-79" for f in xss_findings)
