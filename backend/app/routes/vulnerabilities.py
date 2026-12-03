"""Vulnerability query, export, active verification, and triage endpoints."""

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Literal

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from pymongo import DESCENDING, ReturnDocument

from app.db import get_db
from app.models.vulnerability import (
    ConfidenceBucket,
    DecisionSnapshot,
    RemediationBriefResponse,
    SSVCDecision,
    ScoreBreakdown,
    StatusUpdateRequest,
    TierChangeEvent,
    TriageUpdateRequest,
    VulnerabilityResponse,
    VulnStatus,
)
from app.services.remediation import generate_remediation_brief
from app.services.verifier import verify_vulnerability

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


def _ensure_utc(dt: datetime | None) -> datetime | None:
    """Attach UTC tzinfo if a MongoDB datetime is timezone-naive."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _doc_to_response(doc: dict) -> VulnerabilityResponse:
    """Convert a MongoDB vulnerability document to VulnerabilityResponse."""
    raw_breakdown = doc.get("score_breakdown")
    score_breakdown = (
        ScoreBreakdown(**raw_breakdown)
        if isinstance(raw_breakdown, dict)
        else None
    )
    raw_snapshot = doc.get("decision_snapshot")
    decision_snapshot = (
        DecisionSnapshot(**raw_snapshot)
        if isinstance(raw_snapshot, dict)
        else None
    )
    raw_history = doc.get("tier_history") or []
    tier_history = [
        TierChangeEvent(**item) for item in raw_history if isinstance(item, dict)
    ]
    return VulnerabilityResponse(
        id=str(doc["_id"]),
        fingerprint=doc["fingerprint"],
        host=doc["host"],
        normalized_path=doc["normalized_path"],
        raw_endpoint=doc["raw_endpoint"],
        cve_id=doc.get("cve_id"),
        cwe_id=doc.get("cwe_id"),
        title=doc["title"],
        description=doc.get("description", ""),
        severity=doc["severity"],
        cvss_score=doc["cvss_score"],
        epss_score=doc.get("epss_score", 0.0),
        in_cisa_kev=doc.get("in_cisa_kev", False),
        risk_score=doc.get("risk_score", 0.0),
        score_breakdown=score_breakdown,
        ssvc_decision=doc.get("ssvc_decision", "Track"),
        sla_days=doc.get("sla_days", 60),
        sla_due_at=_ensure_utc(doc.get("sla_due_at")),
        decision_snapshot=decision_snapshot,
        tier_history=tier_history,
        confidence_score=doc.get("confidence_score", 40),
        confidence_bucket=doc.get("confidence_bucket", "Needs Review"),
        sources=doc.get("sources", []),
        evidence=doc.get("evidence", []),
        occurrence_count=doc.get("occurrence_count", 1),
        status=doc.get("status", "Open"),
        suppression_reason=doc.get("suppression_reason"),
        suppression_expires_at=_ensure_utc(doc.get("suppression_expires_at")),
        vex_justification=doc.get("vex_justification"),
        active_verification_status=doc.get("active_verification_status", "unverified"),
        active_verification_note=doc.get("active_verification_note"),
        first_seen=_ensure_utc(doc["first_seen"]),
        last_seen=_ensure_utc(doc["last_seen"]),
    )


def _parse_object_id(vuln_id: str) -> ObjectId:
    """Parse a MongoDB ObjectId string or raise HTTP 400."""
    try:
        return ObjectId(vuln_id)
    except (InvalidId, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid vulnerability ID") from exc


def _build_vuln_query(
    confidence_bucket: ConfidenceBucket | None,
    status: VulnStatus | None,
    host: str | None,
    ssvc_decision: SSVCDecision | None = None,
) -> dict[str, object]:
    """Build MongoDB filter query for vulnerability list/export endpoints."""
    query: dict[str, object] = {}
    if confidence_bucket is not None:
        query["confidence_bucket"] = confidence_bucket
    if status is not None:
        query["status"] = status
    if host is not None and host.strip():
        query["host"] = host.strip().lower()
    if ssvc_decision is not None:
        query["ssvc_decision"] = ssvc_decision
    return query


@router.get("", response_model=list[VulnerabilityResponse])
async def list_vulnerabilities(
    response: Response,
    confidence_bucket: ConfidenceBucket | None = Query(default=None),
    status: VulnStatus | None = Query(default=None),
    host: str | None = Query(default=None),
    ssvc_decision: SSVCDecision | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[VulnerabilityResponse]:
    """List vulnerabilities filtered by bucket, status, host, or SSVC decision, sorted by risk_score desc."""
    query = _build_vuln_query(confidence_bucket, status, host, ssvc_decision)
    db = get_db()
    total_count = await db["vulnerabilities"].count_documents(query)
    response.headers["X-Total-Count"] = str(total_count)

    cursor = (
        db["vulnerabilities"]
        .find(query)
        .sort("risk_score", DESCENDING)
        .skip(offset)
        .limit(limit)
    )
    docs = await cursor.to_list(length=limit)
    return [_doc_to_response(doc) for doc in docs]


@router.get("/export")
async def export_vulnerabilities(
    format: Literal["csv", "github"] = Query(default="csv"),
    confidence_bucket: ConfidenceBucket | None = Query(default=None),
    status: VulnStatus | None = Query(default=None),
    host: str | None = Query(default=None),
    ssvc_decision: SSVCDecision | None = Query(default=None),
) -> Response:
    """Export vulnerabilities as CSV or GitHub Issue JSON payloads."""
    query = _build_vuln_query(confidence_bucket, status, host, ssvc_decision)
    db = get_db()
    docs = await db["vulnerabilities"].find(query).sort("risk_score", DESCENDING).to_list(length=1000)

    if format == "github":
        issues = []
        for doc in docs:
            vuln = _doc_to_response(doc)
            cve_or_cwe = vuln.cve_id or vuln.cwe_id or "N/A"
            body = (
                f"### Vulnerability Summary\n"
                f"- **Host:** `{vuln.host}`\n"
                f"- **Path:** `{vuln.normalized_path}`\n"
                f"- **Identifier:** `{cve_or_cwe}`\n"
                f"- **Severity / Risk Score:** `{vuln.severity}` ({vuln.risk_score}/100)\n"
                f"- **SSVC Decision:** `{vuln.ssvc_decision}` (SLA: {vuln.sla_days} days)\n"
                f"- **Confidence:** `{vuln.confidence_bucket}` ({vuln.confidence_score}/100)\n"
                f"- **Sources:** {', '.join(vuln.sources)}\n\n"
                f"### Description\n{vuln.description or 'No description provided.'}\n"
            )
            labels = [
                f"severity:{vuln.severity.lower()}",
                f"ssvc:{vuln.ssvc_decision.lower().replace('*', '-star')}",
            ]
            if vuln.in_cisa_kev:
                labels.append("cisa-kev")
            issues.append(
                {
                    "title": f"[{vuln.severity}] {vuln.title} ({vuln.host}{vuln.normalized_path})",
                    "body": body,
                    "labels": labels,
                }
            )
        return JSONResponse(content=issues)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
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
    )
    for doc in docs:
        vuln = _doc_to_response(doc)
        writer.writerow(
            [
                vuln.id,
                vuln.title,
                vuln.host,
                vuln.normalized_path,
                vuln.cve_id or "",
                vuln.cwe_id or "",
                vuln.severity,
                vuln.risk_score,
                vuln.ssvc_decision,
                vuln.sla_days,
                vuln.confidence_score,
                vuln.confidence_bucket,
                vuln.status,
                ";".join(vuln.sources),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vulnerabilities.csv"'},
    )


@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
async def get_vulnerability(vuln_id: str) -> VulnerabilityResponse:
    """Retrieve a single vulnerability document by ID."""
    oid = _parse_object_id(vuln_id)
    db = get_db()
    doc = await db["vulnerabilities"].find_one({"_id": oid})
    if doc is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _doc_to_response(doc)


@router.patch("/{vuln_id}/status", response_model=VulnerabilityResponse)
async def update_vulnerability_status(
    vuln_id: str,
    payload: StatusUpdateRequest,
) -> VulnerabilityResponse:
    """Update triage status of a vulnerability."""
    oid = _parse_object_id(vuln_id)
    db = get_db()
    updated = await db["vulnerabilities"].find_one_and_update(
        {"_id": oid},
        {"$set": {"status": payload.status}},
        return_document=ReturnDocument.AFTER,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _doc_to_response(updated)


@router.patch("/{vuln_id}/triage", response_model=VulnerabilityResponse)
async def triage_vulnerability(
    vuln_id: str,
    payload: TriageUpdateRequest,
) -> VulnerabilityResponse:
    """Update vulnerability triage status with VEX-style suppression reason & expiry."""
    oid = _parse_object_id(vuln_id)
    updates: dict[str, object] = {"status": payload.status}

    if payload.status == "False Positive":
        updates["suppression_reason"] = (payload.suppression_reason or "").strip()
        updates["suppression_expires_at"] = payload.suppression_expires_at or (
            datetime.now(timezone.utc) + timedelta(days=30)
        )
        updates["vex_justification"] = payload.vex_justification
    else:
        updates["suppression_reason"] = None
        updates["suppression_expires_at"] = None
        updates["vex_justification"] = None

    db = get_db()
    updated = await db["vulnerabilities"].find_one_and_update(
        {"_id": oid},
        {"$set": updates},
        return_document=ReturnDocument.AFTER,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _doc_to_response(updated)


@router.post("/{vuln_id}/verify", response_model=VulnerabilityResponse)
async def active_verify_vulnerability(vuln_id: str) -> VulnerabilityResponse:
    """Run a safe read-only HTTP probe to actively verify a vulnerability endpoint."""
    oid = _parse_object_id(vuln_id)
    db = get_db()
    updated = await verify_vulnerability(db, oid)
    if updated is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _doc_to_response(updated)


@router.post("/{vuln_id}/remediation-brief", response_model=RemediationBriefResponse)
async def create_remediation_brief(vuln_id: str) -> RemediationBriefResponse:
    """Generate a structured developer fix brief (LLM or deterministic offline fallback)."""
    oid = _parse_object_id(vuln_id)
    db = get_db()
    doc = await db["vulnerabilities"].find_one({"_id": oid})
    if doc is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return await generate_remediation_brief(doc)
