"""Bulk vulnerability rescoring service with immutable tier_history audit trail."""

from datetime import datetime, timedelta, timezone

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import settings
from app.models.vulnerability import EscalatedFinding, TierChangeEvent
from app.services.confidence import compute_confidence
from app.services.deduplicator import is_suppression_expired
from app.services.enrichment import ThreatIntel, enrich_cves, get_vulnrichment_map
from app.services.prioritizer import (
    DEFAULT_ASSET_CRITICALITY_SCORE,
    compute_risk_breakdown,
    evaluate_bod2604_ssvc,
    load_asset_context_map,
)

_VERIFICATION_DELTAS: dict[str, int] = {
    "confirmed": 20,
    "disproved": -25,
    "inconclusive": 0,
    "unverified": 0,
}


async def rescore_with_audit(
    db: AsyncIOMotorDatabase,
    host_filter: str | None = None,
    cve_filter: str | None = None,
    trigger_reason: str = "manual_rescore",
) -> tuple[int, list[EscalatedFinding]]:
    """Rescore vulnerabilities, append tier_history on SSVC change, and return escalations."""
    query: dict[str, object] = {}
    if host_filter is not None and host_filter.strip():
        query["host"] = host_filter.strip().lower()
    if cve_filter is not None and cve_filter.strip():
        query["cve_id"] = cve_filter.strip().upper()

    docs = await db["vulnerabilities"].find(query).to_list(length=5000)
    if not docs:
        return 0, []

    asset_context_map = await load_asset_context_map(db)
    vulnrichment_map = get_vulnrichment_map()
    cves = [str(doc["cve_id"]) for doc in docs if doc.get("cve_id")]
    intel_map = await enrich_cves(cves)
    now = datetime.now(timezone.utc)

    rescored_count = 0
    escalated: list[EscalatedFinding] = []

    for doc in docs:
        host = str(doc.get("host", "")).strip().lower()
        asset_score, exposure = asset_context_map.get(
            host, (DEFAULT_ASSET_CRITICALITY_SCORE, None)
        )

        cve_key = str(doc["cve_id"]).strip().upper() if doc.get("cve_id") else ""
        if cve_key:
            intel = intel_map.get(cve_key, ThreatIntel())
            epss_score = intel.epss_score
            in_cisa_kev = intel.in_cisa_kev
        else:
            epss_score = float(doc.get("epss_score", 0.0))
            in_cisa_kev = bool(doc.get("in_cisa_kev", False))

        cvss_score = float(doc.get("cvss_score", 0.0))
        severity = doc.get("severity", "INFO")
        auto, impact = vulnrichment_map.get(cve_key, (None, None))

        prev_ssvc = doc.get("ssvc_decision", "Track")
        prev_risk = float(doc.get("risk_score", 0.0))

        risk_score, score_breakdown = compute_risk_breakdown(
            cvss_score=cvss_score,
            epss_score=epss_score,
            in_cisa_kev=in_cisa_kev,
            asset_criticality_score=asset_score,
        )
        ssvc_decision, sla_days, decision_snapshot = evaluate_bod2604_ssvc(
            in_cisa_kev=in_cisa_kev,
            epss_score=epss_score,
            severity=severity,
            exposure=exposure,
            automatability=auto,
            technical_impact=impact,
            cvss_score=cvss_score,
        )

        first_seen_dt = doc.get("first_seen") or now
        if isinstance(first_seen_dt, datetime) and first_seen_dt.tzinfo is None:
            first_seen_dt = first_seen_dt.replace(tzinfo=timezone.utc)
        sla_due_at = first_seen_dt + timedelta(days=sla_days)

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

        tier_history = list(doc.get("tier_history") or [])
        tier_changed = ssvc_decision != prev_ssvc
        if tier_changed:
            event = TierChangeEvent(
                timestamp=now,
                previous_ssvc=prev_ssvc,
                new_ssvc=ssvc_decision,
                previous_risk_score=prev_risk,
                new_risk_score=risk_score,
                trigger_reason=trigger_reason,
            )
            tier_history.append(event.model_dump())

        reopened = False
        updates: dict[str, object] = {
            "epss_score": epss_score,
            "in_cisa_kev": in_cisa_kev,
            "risk_score": risk_score,
            "score_breakdown": score_breakdown.model_dump(),
            "ssvc_decision": ssvc_decision,
            "sla_days": sla_days,
            "sla_due_at": sla_due_at,
            "decision_snapshot": decision_snapshot.model_dump(),
            "tier_history": tier_history,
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
                updates["vex_justification"] = None
                reopened = True

        await db["vulnerabilities"].update_one({"_id": doc["_id"]}, {"$set": updates})
        rescored_count += 1

        if tier_changed or reopened:
            escalated.append(
                EscalatedFinding(
                    id=str(doc["_id"]),
                    cve_id=doc.get("cve_id"),
                    title=str(doc.get("title", "")),
                    host=host,
                    previous_ssvc=prev_ssvc,
                    new_ssvc=ssvc_decision,
                    previous_risk_score=prev_risk,
                    new_risk_score=risk_score,
                    reopened=reopened,
                )
            )

    return rescored_count, escalated


async def rescore_all_vulnerabilities(
    db: AsyncIOMotorDatabase,
    host_filter: str | None = None,
    trigger_reason: str = "manual_rescore",
) -> int:
    """Reload asset metadata & threat intel, rescore matching vulnerabilities, and return count."""
    count, _ = await rescore_with_audit(
        db=db,
        host_filter=host_filter,
        trigger_reason=trigger_reason,
    )
    return count
