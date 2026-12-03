"""Phase 2 unit and integration tests for What-If Simulator, SSVC, VEX, Verification, Exports, and Eval."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services.prioritizer import compute_risk_breakdown, compute_ssvc


def _make_nuclei_payload(
    *,
    template_id: str = "test-xss-001",
    name: str = "Reflected XSS in Search",
    severity: str = "high",
    host: str = "intern-test-vm",
    matched_at: str = "http://intern-test-vm/api/search?q=1",
    cve_id: str | None = None,
    cwe_id: str | None = "CWE-79",
    cvss_score: float = 7.5,
    extracted: list[str] | None = None,
) -> bytes:
    """Build a minimal valid Nuclei JSON report payload for testing."""
    classification: dict[str, object] = {"cvss-score": cvss_score}
    if cve_id:
        classification["cve-id"] = [cve_id]
    if cwe_id:
        classification["cwe-id"] = [cwe_id]

    entry: dict[str, object] = {
        "template-id": template_id,
        "host": host,
        "matched-at": matched_at,
        "extracted-results": extracted if extracted is not None else ["<script>alert(1)</script>"],
        "info": {
            "name": name,
            "severity": severity,
            "description": f"Test finding {name}",
            "classification": classification,
        },
    }
    return json.dumps([entry]).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. What-If Asset Simulator & Re-Score
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_what_if_asset_patch_updates_risk_score_and_breakdown(async_client):
    """PATCH /api/assets/{host} from internal/low to public/critical increases risk_score & asset_contribution."""
    create_resp = await async_client.post(
        "/api/assets",
        json={
            "host": "intern-test-vm",
            "name": "Internal Test VM",
            "exposure": "internal",
            "criticality": "low",
        },
    )
    assert create_resp.status_code == 201

    ingest_resp = await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("nuclei.json", _make_nuclei_payload(), "application/json")},
    )
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["new_unique_count"] == 1

    before_list = (await async_client.get("/api/vulnerabilities?host=intern-test-vm")).json()
    assert len(before_list) == 1
    before = before_list[0]
    assert before["score_breakdown"] is not None
    assert before["score_breakdown"]["asset_criticality_score"] == 15.0
    assert before["score_breakdown"]["asset_contribution"] == 2.25

    patch_resp = await async_client.patch(
        "/api/assets/intern-test-vm",
        json={"exposure": "public", "criticality": "critical"},
    )
    assert patch_resp.status_code == 200
    patched_asset = patch_resp.json()
    assert patched_asset["exposure"] == "public"
    assert patched_asset["criticality"] == "critical"

    after_list = (await async_client.get("/api/vulnerabilities?host=intern-test-vm")).json()
    assert len(after_list) == 1
    after = after_list[0]
    assert after["score_breakdown"]["asset_criticality_score"] == 100.0
    assert after["score_breakdown"]["asset_contribution"] == 15.0
    assert after["risk_score"] > before["risk_score"]
    assert after["risk_score"] == pytest.approx(before["risk_score"] + 12.75, abs=0.01)


@pytest.mark.asyncio
async def test_rescore_reopens_expired_false_positives_only(async_client):
    """POST /api/rescore re-evaluates findings and auto-reopens expired False Positive suppressions."""
    p1 = _make_nuclei_payload(
        template_id="exp-fp-1",
        name="Expired FP Finding",
        matched_at="http://intern-test-vm/api/v1/expired",
        cwe_id="CWE-200",
    )
    p2 = _make_nuclei_payload(
        template_id="active-fp-2",
        name="Active FP Finding",
        matched_at="http://intern-test-vm/api/v1/active",
        cwe_id="CWE-201",
    )
    await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("p1.json", p1, "application/json")},
    )
    await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("p2.json", p2, "application/json")},
    )

    vulns = (await async_client.get("/api/vulnerabilities?host=intern-test-vm")).json()
    assert len(vulns) == 2
    by_title = {v["title"]: v for v in vulns}
    expired_id = by_title["Expired FP Finding"]["id"]
    active_id = by_title["Active FP Finding"]["id"]

    past_expiry = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    future_expiry = (datetime.now(timezone.utc) + timedelta(days=15)).isoformat()

    r1 = await async_client.patch(
        f"/api/vulnerabilities/{expired_id}/triage",
        json={
            "status": "False Positive",
            "suppression_reason": "Temporary WAF rule",
            "suppression_expires_at": past_expiry,
        },
    )
    assert r1.status_code == 200

    r2 = await async_client.patch(
        f"/api/vulnerabilities/{active_id}/triage",
        json={
            "status": "False Positive",
            "suppression_reason": "Compensating control active",
            "suppression_expires_at": future_expiry,
        },
    )
    assert r2.status_code == 200

    rescore_resp = await async_client.post("/api/rescore")
    assert rescore_resp.status_code == 200
    rescore_data = rescore_resp.json()
    assert rescore_data["rescored_count"] == 2
    assert "updated_at" in rescore_data

    expired_after = (await async_client.get(f"/api/vulnerabilities/{expired_id}")).json()
    assert expired_after["status"] == "Open"
    assert expired_after["suppression_reason"] is None
    assert expired_after["suppression_expires_at"] is None

    active_after = (await async_client.get(f"/api/vulnerabilities/{active_id}")).json()
    assert active_after["status"] == "False Positive"
    assert active_after["suppression_reason"] == "Compensating control active"


# ---------------------------------------------------------------------------
# 2. SSVC & score_breakdown
# ---------------------------------------------------------------------------


def test_score_breakdown_sums_to_risk_score():
    """Verify score_breakdown components sum exactly to total risk_score."""
    total, breakdown = compute_risk_breakdown(
        cvss_score=8.8,
        epss_score=0.42,
        in_cisa_kev=True,
        asset_criticality_score=70.0,
    )
    component_sum = round(
        breakdown.cvss_contribution
        + breakdown.epss_contribution
        + breakdown.kev_contribution
        + breakdown.asset_contribution,
        2,
    )
    assert component_sum == pytest.approx(total, abs=0.02)
    assert breakdown.kev_contribution == 20.0
    assert breakdown.asset_criticality_score == 70.0


@pytest.mark.parametrize(
    "in_kev,epss,severity,exposure,expected_decision,expected_sla",
    [
        (True, 0.01, "LOW", "internal", "Act", 3),
        (False, 0.55, "HIGH", "internal", "Attend", 14),
        (False, 0.55, "HIGH", "public", "Act", 3),
        (False, 0.25, "MEDIUM", "internal", "Attend", 14),
        (False, 0.02, "CRITICAL", "public", "Attend", 14),
        (False, 0.01, "MEDIUM", "internal", "Track*", 30),
        (False, 0.01, "LOW", "internal", "Track", 60),
    ],
)
def test_ssvc_decision_and_sla_mapping(
    in_kev: bool,
    epss: float,
    severity: str,
    exposure: str,
    expected_decision: str,
    expected_sla: int,
):
    """Verify SSVC maps Act (3d), Attend (14d), Track* (30d), and Track (60d)."""
    decision, sla_days = compute_ssvc(
        in_cisa_kev=in_kev,
        epss_score=epss,
        severity=severity,  # type: ignore[arg-type]
        exposure=exposure,  # type: ignore[arg-type]
    )
    assert decision == expected_decision
    assert sla_days == expected_sla


# ---------------------------------------------------------------------------
# 3. VEX Expiring Suppressions (PATCH /api/vulnerabilities/{id}/triage)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_vex_triage_requires_reason_defaults_30d_and_reopens_on_reingest(async_client):
    """Verify VEX suppression validation (422), 30-day default expiry, and auto-reopen on re-ingest."""
    payload = _make_nuclei_payload(
        template_id="vex-test-1",
        name="VEX Suppression Test",
        matched_at="http://intern-test-vm/api/vex",
        cwe_id="CWE-89",
    )
    ingest_resp = await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("vex.json", payload, "application/json")},
    )
    assert ingest_resp.status_code == 200

    vuln_id = (await async_client.get("/api/vulnerabilities")).json()[0]["id"]

    # Missing suppression_reason when marking False Positive must return 422
    missing_reason_resp = await async_client.patch(
        f"/api/vulnerabilities/{vuln_id}/triage",
        json={"status": "False Positive"},
    )
    assert missing_reason_resp.status_code == 422

    # Valid suppression_reason defaults suppression_expires_at to ~30 days out
    before_call = datetime.now(timezone.utc)
    ok_resp = await async_client.patch(
        f"/api/vulnerabilities/{vuln_id}/triage",
        json={"status": "False Positive", "suppression_reason": "Mitigated by WAF"},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["status"] == "False Positive"
    assert body["suppression_reason"] == "Mitigated by WAF"
    assert body["suppression_expires_at"] is not None

    expires_at = datetime.fromisoformat(body["suppression_expires_at"].replace("Z", "+00:00"))
    delta_days = (expires_at - before_call).total_seconds() / 86400.0
    assert 29.5 <= delta_days <= 30.5

    # Set expiry in the past and re-ingest: must auto-reopen to Open
    past_expiry = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    expire_resp = await async_client.patch(
        f"/api/vulnerabilities/{vuln_id}/triage",
        json={
            "status": "False Positive",
            "suppression_reason": "Expired VEX exception",
            "suppression_expires_at": past_expiry,
        },
    )
    assert expire_resp.status_code == 200

    reingest_resp = await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("vex.json", payload, "application/json")},
    )
    assert reingest_resp.status_code == 200
    assert reingest_resp.json()["suppressed_count"] == 0

    reopened = (await async_client.get(f"/api/vulnerabilities/{vuln_id}")).json()
    assert reopened["status"] == "Open"
    assert reopened["suppression_reason"] is None
    assert reopened["suppression_expires_at"] is None


# ---------------------------------------------------------------------------
# 4. Safe Read-Only HTTP Verification (POST /api/vulnerabilities/{id}/verify)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_active_http_verification_outcomes_and_kev_guardrail(async_client, monkeypatch):
    """Mock httpx HEAD/GET to test 200->confirmed (+20), 404->disproved (-25), 403/timeout->inconclusive (0), and KEV guardrail."""
    non_kev_payload = _make_nuclei_payload(
        template_id="verify-non-kev",
        name="Probeable Endpoint",
        matched_at="http://intern-test-vm/api/probe",
        cwe_id="CWE-79",
    )
    # CVE-2021-44228 is in fallback_data/cisa_kev_snapshot.json -> in_cisa_kev=True
    kev_payload = _make_nuclei_payload(
        template_id="verify-kev",
        name="Log4j KEV Finding",
        severity="critical",
        matched_at="http://intern-test-vm/api/log4j",
        cve_id="CVE-2021-44228",
        cwe_id=None,
        cvss_score=10.0,
    )
    await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("non_kev.json", non_kev_payload, "application/json")},
    )
    await async_client.post(
        "/api/ingest?tool=nuclei&host=intern-test-vm",
        files={"file": ("kev.json", kev_payload, "application/json")},
    )

    vulns = (await async_client.get("/api/vulnerabilities")).json()
    by_title = {v["title"]: v for v in vulns}
    non_kev_id = by_title["Probeable Endpoint"]["id"]
    kev_id = by_title["Log4j KEV Finding"]["id"]

    probe_behavior: dict[str, object] = {"status": 200, "raise": None}

    async def fake_head(self: httpx.AsyncClient, url, *args, **kwargs):
        if probe_behavior["raise"] is not None:
            raise probe_behavior["raise"]  # type: ignore[misc]
        return httpx.Response(
            status_code=int(probe_behavior["status"]),  # type: ignore[arg-type]
            request=httpx.Request("HEAD", str(url)),
        )

    monkeypatch.setattr(httpx.AsyncClient, "head", fake_head)

    # 200 -> confirmed (+20: baseline 40 + evidence 15 + 20 = 75)
    probe_behavior["status"] = 200
    r_200 = await async_client.post(f"/api/vulnerabilities/{non_kev_id}/verify")
    assert r_200.status_code == 200
    d_200 = r_200.json()
    assert d_200["active_verification_status"] == "confirmed"
    assert d_200["confidence_score"] == 75
    assert d_200["confidence_bucket"] == "Confirmed"

    # 404 -> disproved (-25: baseline 40 + evidence 15 - 25 = 30)
    probe_behavior["status"] = 404
    r_404 = await async_client.post(f"/api/vulnerabilities/{non_kev_id}/verify")
    assert r_404.status_code == 200
    d_404 = r_404.json()
    assert d_404["active_verification_status"] == "disproved"
    assert d_404["confidence_score"] == 30
    assert d_404["confidence_bucket"] == "Likely False Positive"

    # 403 -> inconclusive (0: baseline 40 + evidence 15 + 0 = 55)
    probe_behavior["status"] = 403
    r_403 = await async_client.post(f"/api/vulnerabilities/{non_kev_id}/verify")
    assert r_403.status_code == 200
    d_403 = r_403.json()
    assert d_403["active_verification_status"] == "inconclusive"
    assert d_403["confidence_score"] == 55
    assert d_403["confidence_bucket"] == "Needs Review"

    # Timeout -> inconclusive (0)
    probe_behavior["raise"] = httpx.ReadTimeout("Timed out")
    r_timeout = await async_client.post(f"/api/vulnerabilities/{non_kev_id}/verify")
    assert r_timeout.status_code == 200
    d_timeout = r_timeout.json()
    assert d_timeout["active_verification_status"] == "inconclusive"
    assert d_timeout["confidence_score"] == 55

    # 404 on KEV finding -> disproved, but KEV/EPSS guardrail keeps confidence_score >= 75 (Confirmed)
    probe_behavior["raise"] = None
    probe_behavior["status"] = 404
    r_kev_404 = await async_client.post(f"/api/vulnerabilities/{kev_id}/verify")
    assert r_kev_404.status_code == 200
    d_kev = r_kev_404.json()
    assert d_kev["in_cisa_kev"] is True
    assert d_kev["active_verification_status"] == "disproved"
    assert d_kev["confidence_score"] >= 75
    assert d_kev["confidence_bucket"] == "Confirmed"


# ---------------------------------------------------------------------------
# 5. Exports, Demo Loader & Evaluation Metrics
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_demo_load_exports_and_evaluation_metrics(async_client):
    """POST /api/demo/load ingests all 4 sample scans; exports & evaluation metrics return valid payloads."""
    demo_resp = await async_client.post("/api/demo/load")
    assert demo_resp.status_code == 200
    demo_data = demo_resp.json()
    assert demo_data["raw_alert_count"] > 0
    assert demo_data["new_unique_count"] > 0
    assert demo_data["merged_duplicate_count"] > 0

    metrics_resp = await async_client.get("/api/metrics")
    assert metrics_resp.status_code == 200
    total_unique = metrics_resp.json()["total_unique"]
    assert total_unique == demo_data["new_unique_count"]

    # CSV Export
    csv_resp = await async_client.get("/api/vulnerabilities/export?format=csv")
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert rows[0] == [
        "id",
        "title",
        "host",
        "normalized_path",
        "cve_id",
        "cwe_id",
        "severity",
        "risk_score",
        "ssvc_decision",
        "sla_days",
        "confidence_score",
        "confidence_bucket",
        "status",
        "sources",
    ]
    assert len(rows) - 1 == total_unique

    # GitHub Issues Export
    gh_resp = await async_client.get("/api/vulnerabilities/export?format=github")
    assert gh_resp.status_code == 200
    assert gh_resp.headers["content-type"].startswith("application/json")
    issues = gh_resp.json()
    assert isinstance(issues, list)
    assert len(issues) == total_unique
    assert all({"title", "body", "labels"}.issubset(issue.keys()) for issue in issues)

    # Evaluation Metrics
    eval_resp = await async_client.get("/api/metrics/evaluation")
    assert eval_resp.status_code == 200
    eval_data = eval_resp.json()
    assert eval_data["total_labeled"] > 0
    assert (
        eval_data["true_positives"]
        + eval_data["false_negatives"]
        + eval_data["true_negatives"]
        + eval_data["false_positives"]
        == eval_data["total_labeled"]
    )
    assert 0.0 <= eval_data["recall_pct"] <= 100.0
    assert 0.0 <= eval_data["precision_pct"] <= 100.0
    assert 0.0 <= eval_data["fp_reduction_pct"] <= 100.0
    # Regression: aligned labeled_eval_dataset.json paths yield 100% recall on demo scans
    assert eval_data["recall_pct"] == 100.0
    assert eval_data["true_positives"] == 6
    assert eval_data["false_negatives"] == 0
