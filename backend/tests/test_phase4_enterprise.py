"""Phase 4 Enterprise Tests: Continuous Re-Scoring, BOD 26-04 SSVC, OpenVEX & Remediation Brief."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

from app.config import settings
from app.services.enrichment import clear_threat_overrides


@pytest.mark.asyncio
async def test_threat_spike_escalation_tier_history_fp_reopen_and_reset(
    async_client: httpx.AsyncClient,
    test_db: Any,
) -> None:
    """Threat spike escalates dormant CVE to Act, logs tier_history, reopens FP, and resets cleanly."""
    try:
        r_demo = await async_client.post("/api/demo/load")
        assert r_demo.status_code == 200

        # Pick CVE-2022-24999 (non-KEV, low EPSS in Trivy sample) and suppress it as False Positive
        doc = await test_db["vulnerabilities"].find_one({"cve_id": "CVE-2022-24999"})
        assert doc is not None
        vuln_id = str(doc["_id"])
        assert doc["ssvc_decision"] != "Act"

        triage_resp = await async_client.patch(
            f"/api/vulnerabilities/{vuln_id}/triage",
            json={
                "status": "False Positive",
                "suppression_reason": "Dormant path not exposed",
                "vex_justification": "vulnerable_code_not_in_execute_path",
            },
        )
        assert triage_resp.status_code == 200
        assert triage_resp.json()["status"] == "False Positive"

        # Simulate KEV / EPSS spike
        spike_resp = await async_client.post(
            "/api/simulate/threat-spike",
            json={"cve_id": "CVE-2022-24999", "force_kev": True, "epss_score": 0.92},
        )
        assert spike_resp.status_code == 200
        spike_data = spike_resp.json()
        assert spike_data["cve_id"] == "CVE-2022-24999"
        assert spike_data["escalated_count"] >= 1
        escalated = spike_data["escalated_findings"][0]
        assert escalated["new_ssvc"] == "Act"
        assert escalated["reopened"] is True

        detail = (await async_client.get(f"/api/vulnerabilities/{vuln_id}")).json()
        assert detail["status"] == "Open"
        assert detail["ssvc_decision"] == "Act"
        assert detail["confidence_score"] >= 75
        assert detail["confidence_bucket"] == "Confirmed"
        assert len(detail["tier_history"]) >= 1
        assert detail["tier_history"][-1]["new_ssvc"] == "Act"
        assert detail["tier_history"][-1]["trigger_reason"] == "threat_spike:CVE-2022-24999"

        # Reset overrides via DELETE /api/simulate/threat-spike
        reset_resp = await async_client.delete("/api/simulate/threat-spike")
        assert reset_resp.status_code == 200
        assert reset_resp.json()["cleared_overrides"] == 1

        detail_after_reset = (await async_client.get(f"/api/vulnerabilities/{vuln_id}")).json()
        assert detail_after_reset["ssvc_decision"] != "Act"
    finally:
        clear_threat_overrides()


@pytest.mark.asyncio
async def test_bod2604_decision_snapshot_and_sla_due_at(
    async_client: httpx.AsyncClient,
) -> None:
    """Every ingested vulnerability captures 4-variable BOD 26-04 decision_snapshot and sla_due_at."""
    await async_client.post(
        "/api/assets",
        json={
            "host": "localhost:3000",
            "name": "Juice Shop",
            "exposure": "public",
            "criticality": "critical",
        },
    )
    r_demo = await async_client.post("/api/demo/load")
    assert r_demo.status_code == 200

    vulns = (await async_client.get("/api/vulnerabilities")).json()
    log4j = next(v for v in vulns if v.get("cve_id") == "CVE-2021-44228")

    snap = log4j["decision_snapshot"]
    assert snap is not None
    assert snap["exposure"] == "public"
    assert snap["exploitation"] == "active"
    assert snap["automatability"] == "yes"  # from fallback_data/vulnrichment_snapshot.json
    assert snap["technical_impact"] == "total"

    first_seen = datetime.fromisoformat(log4j["first_seen"])
    sla_due_at = datetime.fromisoformat(log4j["sla_due_at"])
    expected_due = first_seen + timedelta(days=log4j["sla_days"])
    assert abs((sla_due_at - expected_due).total_seconds()) < 2


@pytest.mark.asyncio
async def test_openvex_export_compliance_and_justification_rule(
    async_client: httpx.AsyncClient,
    test_db: Any,
) -> None:
    """OpenVEX v0.2.0 export includes justification ONLY when status == 'not_affected'."""
    r_demo = await async_client.post("/api/demo/load")
    assert r_demo.status_code == 200

    docs = await test_db["vulnerabilities"].find({}).to_list(length=20)
    assert len(docs) >= 3
    fp_id = str(docs[0]["_id"])
    fixed_id = str(docs[1]["_id"])

    # Triage one as False Positive with VEX justification
    r1 = await async_client.patch(
        f"/api/vulnerabilities/{fp_id}/triage",
        json={
            "status": "False Positive",
            "suppression_reason": "Mitigated by upstream WAF rule",
            "vex_justification": "inline_mitigations_already_exist",
        },
    )
    assert r1.status_code == 200

    # Mark another as Fixed
    r2 = await async_client.patch(
        f"/api/vulnerabilities/{fixed_id}/status",
        json={"status": "Fixed"},
    )
    assert r2.status_code == 200

    vex_resp = await async_client.get("/api/export/openvex")
    assert vex_resp.status_code == 200
    vex = vex_resp.json()
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert vex["version"] == 1
    assert len(vex["statements"]) == len(docs)

    statuses_seen = {s["status"] for s in vex["statements"]}
    assert "not_affected" in statuses_seen
    assert "fixed" in statuses_seen
    assert "affected" in statuses_seen

    for stmt in vex["statements"]:
        if stmt["status"] == "not_affected":
            assert stmt.get("justification") == "inline_mitigations_already_exist"
        else:
            assert "justification" not in stmt


@pytest.mark.asyncio
async def test_remediation_brief_offline_template_fallback(
    async_client: httpx.AsyncClient,
    test_db: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remediation brief works deterministically offline when no LLM API keys are configured."""
    monkeypatch.setattr(settings, "gemini_api_key", None)
    monkeypatch.setattr(settings, "openai_api_key", None)

    r_demo = await async_client.post("/api/demo/load")
    assert r_demo.status_code == 200

    sqli = await test_db["vulnerabilities"].find_one({"cwe_id": "CWE-89"})
    assert sqli is not None

    resp = await async_client.post(f"/api/vulnerabilities/{sqli['_id']}/remediation-brief")
    assert resp.status_code == 200
    data = resp.json()
    assert data["generator_mode"] == "offline_template"
    assert len(data["recommended_fix_steps"]) >= 2
    assert len(data["verification_checklist"]) >= 2
    assert "### Root Cause" in data["markdown_brief"]
    assert "### Recommended Fix Steps" in data["markdown_brief"]
