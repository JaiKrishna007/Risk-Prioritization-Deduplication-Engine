"""Phase 3 Stress, Adversarial Input, Offline & Scanner Health Hardening Tests."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import pytest

from app.models.vulnerability import NormalizedFinding
from app.services.deduplicator import process_findings
from app.services.enrichment import ThreatIntel, fetch_epss_scores


@pytest.mark.asyncio
async def test_mongodb_indexes_configured(test_db: Any) -> None:
    """Verify unique fingerprint and compound (host, normalized_path) indexes exist."""
    vuln_indexes = await test_db["vulnerabilities"].index_information()
    key_lists = [info["key"] for info in vuln_indexes.values()]
    assert [("fingerprint", 1)] in key_lists
    assert [("host", 1), ("normalized_path", 1)] in key_lists

    fp_index = next(
        info for info in vuln_indexes.values() if info["key"] == [("fingerprint", 1)]
    )
    assert fp_index.get("unique") is True


@pytest.mark.asyncio
async def test_epss_lookup_batches_cves_in_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify 120 unique CVEs are fetched in 3 batched HTTP calls (50/chunk), not 120 calls."""
    calls: list[str] = []

    async def _mock_get(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        calls.append(url)
        params = kwargs.get("params") or {}
        cves = str(params.get("cve", "")).split(",")
        payload = {
            "status": "OK",
            "data": [{"cve": c, "epss": "0.12"} for c in cves if c],
        }
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx.AsyncClient, "get", _mock_get)
    cve_list = [f"CVE-2024-{1000 + i}" for i in range(120)]
    scores = await fetch_epss_scores(cve_list)

    assert len(scores) == 120
    assert len(calls) == 3  # 50 + 50 + 20


@pytest.mark.asyncio
async def test_volume_stress_2100_alerts_dedup_and_latency(test_db: Any) -> None:
    """Ingest 2,100 synthetic alerts (630 unique + 1,470 duplicates = 70% dup rate)."""
    findings: list[NormalizedFinding] = []
    # 630 unique findings; first 420 appear 4 times (1,680), next 210 appear 2 times (420) => 2,100 total
    for idx in range(630):
        repeats = 4 if idx < 420 else 2
        for rep in range(repeats):
            findings.append(
                NormalizedFinding(
                    source_tool="zap" if rep % 2 == 0 else "nuclei",
                    host="stress-target.local",
                    normalized_path=f"/api/v1/resource/{idx}",
                    raw_endpoint=f"https://stress-target.local/api/v1/resource/{idx}?r={rep}",
                    cve_id=None,
                    cwe_id=f"CWE-{79 + (idx % 10)}",
                    rule_id=f"rule-{idx}",
                    title=f"Synthetic Vulnerability #{idx}",
                    severity="HIGH" if idx % 3 == 0 else "MEDIUM",
                    cvss_score=7.5 if idx % 3 == 0 else 5.0,
                    evidence=[f"proof-{idx}-{rep}"],
                )
            )

    assert len(findings) == 2100
    intel_map: dict[str, ThreatIntel] = {}

    start = time.perf_counter()
    result = await process_findings(db=test_db, findings=findings, intel_map=intel_map)
    elapsed = time.perf_counter() - start

    assert result.raw_alert_count == 2100
    assert result.new_unique_count == 630
    assert result.merged_duplicate_count == 1470
    assert result.suppressed_count == 0
    assert await test_db["vulnerabilities"].count_documents({}) == 630
    assert elapsed < 30.0


@pytest.mark.asyncio
async def test_adversarial_and_malformed_uploads_return_clean_400_never_500(
    async_client: httpx.AsyncClient,
) -> None:
    """Truncated JSON, empty uploads, mismatched formats, and missing fields never 500."""
    # (a) Truncated / corrupted JSON
    r_corrupt = await async_client.post(
        "/api/ingest?tool=zap",
        files={"file": ("corrupt.json", b'{"site": [{"alerts": [', "application/json")},
    )
    assert r_corrupt.status_code == 400

    # (b) Empty file upload
    r_empty = await async_client.post(
        "/api/ingest?tool=nuclei",
        files={"file": ("empty.json", b"   \n  ", "application/json")},
    )
    assert r_empty.status_code == 400

    # (c) Mismatched tool/file format (Trivy JSON uploaded as tool=sarif)
    trivy_payload = json.dumps({"Results": [{"Target": "img", "Vulnerabilities": []}]}).encode()
    r_mismatch = await async_client.post(
        "/api/ingest?tool=sarif",
        files={"file": ("trivy.json", trivy_payload, "application/json")},
    )
    assert r_mismatch.status_code in (200, 400)
    assert r_mismatch.status_code < 500

    # (d) Alert missing host -> gracefully skipped (200, 0 raw alerts, never 500)
    missing_host_nuclei = json.dumps(
        [{"template-id": "bare-check", "info": {"name": "Bare Check", "severity": "medium"}}]
    ).encode()
    r_missing_host = await async_client.post(
        "/api/ingest?tool=nuclei",
        files={"file": ("missing_host.json", missing_host_nuclei, "application/json")},
    )
    assert r_missing_host.status_code == 200
    assert r_missing_host.json()["raw_alert_count"] == 0

    # (e) Alert missing cvss_score and cve_id -> ingested with severity CVSS fallback
    minimal_nuclei = json.dumps(
        [
            {
                "template-id": "bare-check",
                "matched-at": "http://localhost:3000/api/ping",
                "info": {"name": "Bare Check", "severity": "medium"},
            }
        ]
    ).encode()
    r_minimal = await async_client.post(
        "/api/ingest?tool=nuclei",
        files={"file": ("minimal.json", minimal_nuclei, "application/json")},
    )
    assert r_minimal.status_code == 200
    assert r_minimal.json()["new_unique_count"] == 1


@pytest.mark.asyncio
async def test_scanner_health_warning_on_zero_alerts_after_prior_findings(
    async_client: httpx.AsyncClient,
) -> None:
    """Ingesting 0 alerts for a (tool, host) pair that previously had findings emits health_warning."""
    first_scan = json.dumps(
        {
            "site": [
                {
                    "@name": "http://localhost:3000",
                    "alerts": [
                        {
                            "pluginid": "10021",
                            "name": "X-Content-Type-Options Header Missing",
                            "riskcode": "1",
                            "confidence": "2",
                            "cweid": "693",
                            "instances": [{"uri": "http://localhost:3000/"}],
                        }
                    ],
                }
            ]
        }
    ).encode()

    r1 = await async_client.post(
        "/api/ingest?tool=zap&host=localhost:3000",
        files={"file": ("zap1.json", first_scan, "application/json")},
    )
    assert r1.status_code == 200
    assert r1.json()["health_warning"] is None

    empty_zap = json.dumps({"site": []}).encode()
    r2 = await async_client.post(
        "/api/ingest?tool=zap&host=localhost:3000",
        files={"file": ("zap2.json", empty_zap, "application/json")},
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["raw_alert_count"] == 0
    assert body2["health_warning"] is not None
    assert "zap" in body2["health_warning"].lower()
