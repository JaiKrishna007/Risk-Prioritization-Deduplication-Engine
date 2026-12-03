"""Two-tier SHA-256 + RapidFuzz deduplication and merge engine."""

import hashlib
from datetime import datetime, timedelta, timezone

from motor.motor_asyncio import AsyncIOMotorDatabase
from pydantic import BaseModel
from rapidfuzz import fuzz

from app.config import settings
from app.models.vulnerability import NormalizedFinding, SeverityLevel, VulnerabilityInDB
from app.services.confidence import compute_confidence
from app.services.enrichment import ThreatIntel, get_vulnrichment_map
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


def is_suppression_expired(expires_at: datetime | None, now: datetime) -> bool:
    """Return True when a suppression expiry timestamp is set and <= now."""
    if expires_at is None:
        return False
    aware_expires = (
        expires_at.replace(tzinfo=timezone.utc)
        if expires_at.tzinfo is None
        else expires_at
    )
    return aware_expires <= now

_SEVERITY_RANK: dict[SeverityLevel, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class DeduplicationResult(BaseModel):
    """Counts produced by processing a batch of normalized findings."""

    raw_alert_count: int = 0
    new_unique_count: int = 0
    merged_duplicate_count: int = 0
    suppressed_count: int = 0


def compute_fingerprint(
    host: str,
    normalized_path: str,
    cve_id: str | None = None,
    cwe_id: str | None = None,
    rule_id: str | None = None,
    title: str = "",
) -> str:
    """Compute Tier-1 SHA-256 fingerprint using cve_id > cwe_id > rule_id > title."""
    vuln_id = (cve_id or cwe_id or rule_id or title).strip()
    payload = f"{host}|{normalized_path}|{vuln_id}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _max_severity(sev_a: SeverityLevel, sev_b: SeverityLevel) -> SeverityLevel:
    """Return the higher severity level between two standardized severities."""
    return sev_a if _SEVERITY_RANK.get(sev_a, 0) >= _SEVERITY_RANK.get(sev_b, 0) else sev_b


def _merge_unique_str(existing: list[str], incoming: list[str], strip_empty: bool = False) -> list[str]:
    """Merge two string lists preserving insertion order without duplicates."""
    seen: set[str] = set()
    merged: list[str] = []
    for item in [*existing, *incoming]:
        val = item.strip() if strip_empty else item
        if strip_empty and not val:
            continue
        if val not in seen:
            seen.add(val)
            merged.append(val)
    return merged


async def _find_existing_match(
    vulns_col,
    finding: NormalizedFinding,
    fingerprint: str,
) -> dict | None:
    """Run Tier-1 exact fingerprint lookup followed by Tier-2 RapidFuzz fallback."""
    exact = await vulns_col.find_one({"fingerprint": fingerprint})
    if exact is not None:
        return exact

    best_doc: dict | None = None
    best_score: float = -1.0
    cursor = vulns_col.find(
        {"host": finding.host, "normalized_path": finding.normalized_path}
    )
    async for candidate in cursor:
        candidate_title = candidate.get("title", "")
        score = float(fuzz.token_set_ratio(finding.title, candidate_title))
        if score >= settings.fuzzy_match_threshold and score > best_score:
            best_score = score
            best_doc = candidate
    return best_doc


async def process_findings(
    db: AsyncIOMotorDatabase,
    findings: list[NormalizedFinding],
    intel_map: dict[str, ThreatIntel],
) -> DeduplicationResult:
    """Deduplicate, merge, score, and persist normalized findings into MongoDB."""
    result = DeduplicationResult(raw_alert_count=len(findings))
    if not findings:
        return result

    vulns_col = db["vulnerabilities"]
    asset_context_map = await load_asset_context_map(db)
    vulnrichment_map = get_vulnrichment_map()
    now = datetime.now(timezone.utc)

    for finding in findings:
        cve_key = finding.cve_id.strip().upper() if finding.cve_id else ""
        intel = intel_map.get(cve_key, ThreatIntel())
        asset_score, exposure = asset_context_map.get(
            finding.host.lower(), (DEFAULT_ASSET_CRITICALITY_SCORE, None)
        )

        fingerprint = compute_fingerprint(
            host=finding.host,
            normalized_path=finding.normalized_path,
            cve_id=finding.cve_id,
            cwe_id=finding.cwe_id,
            rule_id=finding.rule_id,
            title=finding.title,
        )
        existing = await _find_existing_match(vulns_col, finding, fingerprint)

        if existing is None:
            sources = [finding.source_tool]
            evidence = _merge_unique_str([], finding.evidence, strip_empty=True)
            conf_score, conf_bucket = compute_confidence(
                sources=sources,
                evidence=evidence,
                severity=finding.severity,
                low_confidence_flag=finding.low_confidence,
                in_cisa_kev=intel.in_cisa_kev,
                epss_score=intel.epss_score,
            )
            risk_score, score_breakdown = compute_risk_breakdown(
                cvss_score=finding.cvss_score,
                epss_score=intel.epss_score,
                in_cisa_kev=intel.in_cisa_kev,
                asset_criticality_score=asset_score,
            )
            cve_upper = finding.cve_id.strip().upper() if finding.cve_id else ""
            auto, impact = vulnrichment_map.get(cve_upper, (None, None))
            ssvc_decision, sla_days, decision_snapshot = evaluate_bod2604_ssvc(
                in_cisa_kev=intel.in_cisa_kev,
                epss_score=intel.epss_score,
                severity=finding.severity,
                exposure=exposure,
                automatability=auto,
                technical_impact=impact,
                cvss_score=finding.cvss_score,
            )
            sla_due_at = now + timedelta(days=sla_days)
            doc = VulnerabilityInDB(
                fingerprint=fingerprint,
                host=finding.host,
                normalized_path=finding.normalized_path,
                raw_endpoint=finding.raw_endpoint,
                cve_id=finding.cve_id,
                cwe_id=finding.cwe_id,
                rule_id=finding.rule_id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                cvss_score=finding.cvss_score,
                epss_score=intel.epss_score,
                in_cisa_kev=intel.in_cisa_kev,
                risk_score=risk_score,
                score_breakdown=score_breakdown,
                ssvc_decision=ssvc_decision,
                sla_days=sla_days,
                sla_due_at=sla_due_at,
                decision_snapshot=decision_snapshot,
                tier_history=[],
                confidence_score=conf_score,
                confidence_bucket=conf_bucket,
                sources=sources,
                evidence=evidence,
                occurrence_count=1,
                status="Open",
                low_confidence_flag=finding.low_confidence,
                first_seen=now,
                last_seen=now,
            )
            await vulns_col.insert_one(doc.model_dump())
            result.new_unique_count += 1
            continue

        # Existing vulnerability found — evaluate status & merge rules.
        merged_epss = max(float(existing.get("epss_score", 0.0)), intel.epss_score)
        merged_kev = bool(existing.get("in_cisa_kev", False)) or intel.in_cisa_kev
        existing_status = existing.get("status", "Open")
        override_triggered = (
            merged_kev or merged_epss >= settings.kev_epss_override_threshold
        )
        suppression_expired = is_suppression_expired(
            existing.get("suppression_expires_at"), now
        )

        if existing_status == "False Positive" and not override_triggered and not suppression_expired:
            result.suppressed_count += 1
            continue

        clear_suppression = False
        if existing_status in {"False Positive", "Fixed"}:
            new_status = "Open"
            if existing_status == "False Positive":
                clear_suppression = True
        else:
            new_status = existing_status

        merged_sources = _merge_unique_str(
            existing.get("sources", []), [finding.source_tool]
        )
        merged_evidence = _merge_unique_str(
            existing.get("evidence", []), finding.evidence, strip_empty=True
        )
        merged_cvss = max(float(existing.get("cvss_score", 0.0)), finding.cvss_score)
        merged_severity = _max_severity(
            existing.get("severity", "INFO"), finding.severity
        )
        merged_low_conf = (
            bool(existing.get("low_confidence_flag", False)) and finding.low_confidence
        )
        verif_delta = _VERIFICATION_DELTAS.get(
            existing.get("active_verification_status", "unverified"), 0
        )

        conf_score, conf_bucket = compute_confidence(
            sources=merged_sources,
            evidence=merged_evidence,
            severity=merged_severity,
            low_confidence_flag=merged_low_conf,
            in_cisa_kev=merged_kev,
            epss_score=merged_epss,
            active_verification_delta=verif_delta,
        )
        risk_score, score_breakdown = compute_risk_breakdown(
            cvss_score=merged_cvss,
            epss_score=merged_epss,
            in_cisa_kev=merged_kev,
            asset_criticality_score=asset_score,
        )
        merged_cve = existing.get("cve_id") or finding.cve_id
        cve_upper = merged_cve.strip().upper() if merged_cve else ""
        auto, impact = vulnrichment_map.get(cve_upper, (None, None))
        ssvc_decision, sla_days, decision_snapshot = evaluate_bod2604_ssvc(
            in_cisa_kev=merged_kev,
            epss_score=merged_epss,
            severity=merged_severity,
            exposure=exposure,
            automatability=auto,
            technical_impact=impact,
            cvss_score=merged_cvss,
        )
        first_seen_dt = existing.get("first_seen") or now
        if isinstance(first_seen_dt, datetime) and first_seen_dt.tzinfo is None:
            first_seen_dt = first_seen_dt.replace(tzinfo=timezone.utc)
        sla_due_at = first_seen_dt + timedelta(days=sla_days)

        updates: dict = {
            "cve_id": merged_cve,
            "cwe_id": existing.get("cwe_id") or finding.cwe_id,
            "rule_id": existing.get("rule_id") or finding.rule_id,
            "description": existing.get("description") or finding.description,
            "severity": merged_severity,
            "cvss_score": merged_cvss,
            "epss_score": merged_epss,
            "in_cisa_kev": merged_kev,
            "risk_score": risk_score,
            "score_breakdown": score_breakdown.model_dump(),
            "ssvc_decision": ssvc_decision,
            "sla_days": sla_days,
            "sla_due_at": sla_due_at,
            "decision_snapshot": decision_snapshot.model_dump(),
            "confidence_score": conf_score,
            "confidence_bucket": conf_bucket,
            "sources": merged_sources,
            "evidence": merged_evidence,
            "occurrence_count": int(existing.get("occurrence_count", 1)) + 1,
            "status": new_status,
            "low_confidence_flag": merged_low_conf,
            "last_seen": now,
        }
        if clear_suppression:
            updates["suppression_reason"] = None
            updates["suppression_expires_at"] = None

        await vulns_col.update_one({"_id": existing["_id"]}, {"$set": updates})
        result.merged_duplicate_count += 1

    return result
