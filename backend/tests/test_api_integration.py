"""FastAPI integration tests using isolated mongomock-motor DB and httpx AsyncClient."""

from __future__ import annotations

from pathlib import Path

import pytest

SAMPLE_SCANS_DIR = Path(__file__).resolve().parents[2] / "sample_scans"


@pytest.mark.asyncio
async def test_health_and_assets_crud(async_client):
    health = await async_client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    create_resp = await async_client.post(
        "/api/assets",
        json={
            "host": "localhost:3000",
            "name": "OWASP Juice Shop",
            "exposure": "public",
            "criticality": "critical",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["host"] == "localhost:3000"
    assert created["exposure"] == "public"
    assert created["criticality"] == "critical"

    list_resp = await async_client.get("/api/assets")
    assert list_resp.status_code == 200
    assets = list_resp.json()
    assert len(assets) == 1
    assert assets[0]["host"] == "localhost:3000"


@pytest.mark.asyncio
async def test_ingest_validation_and_multi_scanner_dedup_metrics(async_client):
    # Unsupported tool rejected with 400
    bad_tool = await async_client.post(
        "/api/ingest?tool=nessus",
        files={"file": ("scan.json", b"{}", "application/json")},
    )
    assert bad_tool.status_code == 400

    # Register asset first so risk scoring uses public/critical
    await async_client.post(
        "/api/assets",
        json={
            "host": "localhost:3000",
            "name": "Juice Shop",
            "exposure": "public",
            "criticality": "critical",
        },
    )

    zap_bytes = (SAMPLE_SCANS_DIR / "zap_report.json").read_bytes()
    nuclei_bytes = (SAMPLE_SCANS_DIR / "nuclei_report.json").read_bytes()
    trivy_bytes = (SAMPLE_SCANS_DIR / "trivy_report.json").read_bytes()
    sarif_bytes = (SAMPLE_SCANS_DIR / "semgrep_report.sarif").read_bytes()

    r_zap = await async_client.post(
        "/api/ingest?tool=zap",
        files={"file": ("zap_report.json", zap_bytes, "application/json")},
    )
    assert r_zap.status_code == 200
    d_zap = r_zap.json()
    assert d_zap["raw_alert_count"] > 0
    assert d_zap["new_unique_count"] > 0

    r_nuclei = await async_client.post(
        "/api/ingest?tool=nuclei",
        files={"file": ("nuclei_report.json", nuclei_bytes, "application/json")},
    )
    assert r_nuclei.status_code == 200
    d_nuclei = r_nuclei.json()
    assert d_nuclei["raw_alert_count"] > 0

    r_trivy = await async_client.post(
        "/api/ingest?tool=trivy",
        files={"file": ("trivy_report.json", trivy_bytes, "application/json")},
    )
    assert r_trivy.status_code == 200

    r_sarif = await async_client.post(
        "/api/ingest?tool=sarif&host=localhost:3000",
        files={"file": ("semgrep_report.sarif", sarif_bytes, "application/json")},
    )
    assert r_sarif.status_code == 200

    # Verify list vulnerabilities sorted by risk_score descending
    vulns_resp = await async_client.get("/api/vulnerabilities")
    assert vulns_resp.status_code == 200
    vulns = vulns_resp.json()
    assert len(vulns) > 0
    risk_scores = [v["risk_score"] for v in vulns]
    assert risk_scores == sorted(risk_scores, reverse=True)

    # Verify metrics match
    metrics_resp = await async_client.get("/api/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    expected_raw = (
        d_zap["raw_alert_count"]
        + d_nuclei["raw_alert_count"]
        + r_trivy.json()["raw_alert_count"]
        + r_sarif.json()["raw_alert_count"]
    )
    assert metrics["total_raw_alerts"] == expected_raw
    assert metrics["total_unique"] == len(vulns)
    assert sum(metrics["bucket_counts"].values()) == len(vulns)
    assert metrics["noise_reduction_pct"] >= 0.0

    # Verify scan-runs history endpoint
    runs_resp = await async_client.get("/api/scan-runs?limit=10")
    assert runs_resp.status_code == 200
    runs = runs_resp.json()
    assert len(runs) == 4
    assert all("scan_id" in r and "source_tool" in r and "ingested_at" in r for r in runs)


@pytest.mark.asyncio
async def test_vulnerability_detail_and_status_triage_validation(async_client):
    nuclei_bytes = (SAMPLE_SCANS_DIR / "nuclei_report.json").read_bytes()
    await async_client.post(
        "/api/ingest?tool=nuclei",
        files={"file": ("nuclei_report.json", nuclei_bytes, "application/json")},
    )

    vulns = (await async_client.get("/api/vulnerabilities")).json()
    assert len(vulns) > 0
    target_id = vulns[0]["id"]

    # Detail endpoint
    detail = await async_client.get(f"/api/vulnerabilities/{target_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == target_id
    assert isinstance(detail.json()["sources"], list)
    assert isinstance(detail.json()["evidence"], list)

    # Invalid ID -> 400
    bad_id = await async_client.get("/api/vulnerabilities/not-an-object-id")
    assert bad_id.status_code == 400

    # Non-existent ID -> 404
    missing_id = await async_client.get("/api/vulnerabilities/507f1f77bcf86cd799439011")
    assert missing_id.status_code == 404

    # Invalid status enum -> 422
    bad_status = await async_client.patch(
        f"/api/vulnerabilities/{target_id}/status",
        json={"status": "Ignored"},
    )
    assert bad_status.status_code == 422

    # Valid status transitions
    for new_status in ("Confirmed", "False Positive", "Fixed", "Open"):
        patch_resp = await async_client.patch(
            f"/api/vulnerabilities/{target_id}/status",
            json={"status": new_status},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["status"] == new_status

    # Filter by status and confidence_bucket
    filtered = await async_client.get(
        "/api/vulnerabilities",
        params={"status": "Open", "confidence_bucket": vulns[0]["confidence_bucket"]},
    )
    assert filtered.status_code == 200
    assert any(v["id"] == target_id for v in filtered.json())
