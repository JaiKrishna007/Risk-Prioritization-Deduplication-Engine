"""Bulk vulnerability rescoring service for asset updates and threat intel refreshes."""

from datetime import datetime, timezone

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import settings
from app.services.confidence import compute_confidence
from app.services.deduplicator import is_suppression_expired
from app.services.enrichment import ThreatIntel, enrich_cves
from app.services.prioritizer import (
    DEFAULT_ASSET_CRITICALITY_SCORE,
    compute_risk_breakdown,
    compute_ssvc,
    load_asset_context_map,
)

_VERIFICATION_DELTAS: dict[str, int] = {
    "confirmed": 20,
    "disproved": -25,
    "inconclusive": 0,
    "unverified": 0,
}


async def rescore_all_vulnerabilities(
    db: AsyncIOMotorDatabase,
    host_filter: str | None = None,
) -> int:
    """Reload asset metadata & threat intel, rescore matching vulnerabilities, and reopen expired FPs."""
    query: dict[str, object] = {}
    if host_filter is not None and host_filter.strip():
        query["host"] = host_filter.strip().lower()

    docs = await db["vulnerabilities"].find(query).to_list(length=5000)
    if not docs:
        return 0

    asset_context_map = await load_asset_context_map(db)
    cves = [str(doc["cve_id"]) for doc in docs if doc.get("cve_id")]
    intel_map = await enrich_cves(cves)
    now = datetime.now(timezone.utc)

    rescored_count = 0
    for doc in docs:
        host = str(doc.get("host", "")).strip().lower()
        asset_score, exposure = asset_context_map.get(
            host, (DEFAULT_ASSET_CRITICALITY_SCORE, None)
        )

        cve_key = str(doc["cve_id"]).strip().upper() if doc.get("cve_id") else ""
        intel = intel_map.get(cve_key, ThreatIntel())

        epss_score = max(float(doc.get("epss_score", 0.0)), intel.epss_score)
        in_cisa_kev = bool(doc.get("in_cisa_kev", False)) or intel.in_cisa_kev
        cvss_score = float(doc.get("cvss_score", 0.0))
        severity = doc.get("severity", "INFO")

        risk_score, score_breakdown = compute_risk_breakdown(
            cvss_score=cvss_score,
            epss_score=epss_score,
            in_cisa_kev=in_cisa_kev,
            asset_criticality_score=asset_score,
        )
        ssvc_decision, sla_days = compute_ssvc(
            in_cisa_kev=in_cisa_kev,
            epss_score=epss_score,
            severity=severity,
            exposure=exposure,
        )

        verif_delta = _VERIFICATION_DELTAS.get(
            doc.get("active_verification_status", "unverified"), 0
        )
        conf_score, conf_bucket = compute_confidence(
            sources=doc.get("sources", []),
            evidence=doc.get("evidence", []),
            severity=severity,
            low_confidence_flag=bool(doc.get("low_confidence_flag", False)),
            in_cisa_kev=in_cisa_kev,
            epss_score=epss_score,
            active_verification_delta=verif_delta,
        )

        updates: dict[str, object] = {
            "epss_score": epss_score,
            "in_cisa_kev": in_cisa_kev,
            "risk_score": risk_score,
            "score_breakdown": score_breakdown.model_dump(),
            "ssvc_decision": ssvc_decision,
            "sla_days": sla_days,
            "confidence_score": conf_score,
            "confidence_bucket": conf_bucket,
        }

        if doc.get("status") == "False Positive":
            override_triggered = (
                in_cisa_kev or epss_score >= settings.kev_epss_override_threshold
            )
            suppression_expired = is_suppression_expired(
                doc.get("suppression_expires_at"), now
            )
            if override_triggered or suppression_expired:
                updates["status"] = "Open"
                updates["suppression_reason"] = None
                updates["suppression_expires_at"] = None

        await db["vulnerabilities"].update_one({"_id": doc["_id"]}, {"$set": updates})
        rescored_count += 1

    return rescored_count
