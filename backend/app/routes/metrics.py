"""Dashboard KPI metrics, evaluation, rescoring, threat-spike simulation, and OpenVEX export."""

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pymongo import DESCENDING

from app.db import get_db
from app.models.scan_run import (
    EvaluationMetricsResponse,
    MetricsResponse,
    RescoreResponse,
)
from app.models.vulnerability import ThreatSpikeRequest, ThreatSpikeResponse
from app.services.enrichment import clear_threat_overrides, set_threat_override
from app.services.metrics import compute_metrics, evaluate_against_labeled_dataset
from app.services.rescorer import rescore_all_vulnerabilities, rescore_with_audit

router = APIRouter(prefix="/api", tags=["metrics"])


@router.get("/metrics", response_model=MetricsResponse)
async def get_metrics() -> MetricsResponse:
    """Return aggregated ingestion and deduplication KPIs."""
    db = get_db()
    return await compute_metrics(db)


@router.get("/metrics/evaluation", response_model=EvaluationMetricsResponse)
async def get_evaluation_metrics() -> EvaluationMetricsResponse:
    """Evaluate current vulnerabilities against the labeled ground-truth dataset."""
    db = get_db()
    return await evaluate_against_labeled_dataset(db)


@router.post("/rescore", response_model=RescoreResponse)
async def trigger_rescore() -> RescoreResponse:
    """Recalculate risk scores, SSVC decisions, and expired suppressions for all findings."""
    db = get_db()
    count = await rescore_all_vulnerabilities(db, trigger_reason="manual_rescore")
    return RescoreResponse(
        rescored_count=count,
        updated_at=datetime.now(timezone.utc),
    )


@router.post("/simulate/threat-spike", response_model=ThreatSpikeResponse)
async def simulate_threat_spike(payload: ThreatSpikeRequest) -> ThreatSpikeResponse:
    """Inject an in-memory KEV/EPSS spike for a CVE, rescore, and return escalated findings."""
    cve_upper = payload.cve_id.strip().upper()
    set_threat_override(
        cve_id=cve_upper,
        epss_score=payload.epss_score,
        in_cisa_kev=payload.force_kev,
    )
    db = get_db()
    _, escalated = await rescore_with_audit(
        db=db,
        cve_filter=cve_upper,
        trigger_reason=f"threat_spike:{cve_upper}",
    )
    return ThreatSpikeResponse(
        cve_id=cve_upper,
        escalated_count=len(escalated),
        escalated_findings=escalated,
    )


@router.delete("/simulate/threat-spike")
async def reset_threat_spike() -> dict[str, int]:
    """Clear all in-memory threat overrides and rescore affected findings."""
    cleared = clear_threat_overrides()
    db = get_db()
    rescored, _ = await rescore_with_audit(
        db=db,
        trigger_reason="threat_spike_reset",
    )
    return {"cleared_overrides": cleared, "rescored_count": rescored}


@router.get("/export/openvex")
async def export_openvex() -> JSONResponse:
    """Emit a standards-compliant OpenVEX v0.2.0 JSON document from triaged vulnerabilities."""
    db = get_db()
    docs = (
        await db["vulnerabilities"]
        .find({})
        .sort("risk_score", DESCENDING)
        .to_list(length=5000)
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    statements: list[dict[str, object]] = []

    for doc in docs:
        raw_status = doc.get("status", "Open")
        if raw_status == "False Positive":
            vex_status = "not_affected"
        elif raw_status == "Fixed":
            vex_status = "fixed"
        else:
            vex_status = "affected"

        vuln_identifier = doc.get("cve_id") or doc.get("cwe_id") or str(doc["_id"])
        stmt: dict[str, object] = {
            "vulnerability": {
                "@id": f"https://nvd.nist.gov/vuln/detail/{doc['cve_id']}"
                if doc.get("cve_id")
                else f"urn:vuln:{vuln_identifier}",
                "name": str(vuln_identifier),
                "description": str(doc.get("title", "")),
            },
            "products": [
                {
                    "@id": f"pkg:generic/{doc.get('host', 'unknown')}{doc.get('normalized_path', '/')}",
                }
            ],
            "status": vex_status,
            "timestamp": now_iso,
        }

        if vex_status == "not_affected":
            stmt["justification"] = (
                doc.get("vex_justification") or "vulnerable_code_not_in_execute_path"
            )
            if doc.get("suppression_reason"):
                stmt["impact_statement"] = str(doc["suppression_reason"])

        statements.append(stmt)

    openvex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://risk-engine.local/vex/{uuid4()}",
        "author": "Risk Prioritization & Deduplication Engine",
        "timestamp": now_iso,
        "version": 1,
        "statements": statements,
    }
    return JSONResponse(
        content=openvex_doc,
        headers={"Content-Disposition": 'attachment; filename="openvex.json"'},
    )
