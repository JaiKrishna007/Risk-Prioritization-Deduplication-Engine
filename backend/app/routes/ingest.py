"""Scan ingestion endpoints: POST /api/ingest and POST /api/demo/load."""

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, File, HTTPException, Query, Response, UploadFile
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import REPO_ROOT
from app.db import get_db
from app.models.scan_run import IngestResponse, ScanRunInDB
from app.services.deduplicator import DeduplicationResult, process_findings
from app.services.enrichment import enrich_cves
from app.services.normalizer import canonicalize_host, normalize_scan

router = APIRouter(prefix="/api", tags=["ingest"])

MAX_UPLOAD_BYTES = 25 * 1024 * 1024

_DEMO_SCANS: list[tuple[str, str]] = [
    ("zap", "zap_report.json"),
    ("nuclei", "nuclei_report.json"),
    ("trivy", "trivy_report.json"),
    ("sarif", "semgrep_report.sarif"),
]


async def _check_scanner_health_warning(
    db: AsyncIOMotorDatabase,
    normalized_tool: str,
    canonical_host: str | None,
) -> str | None:
    """Return a non-blocking warning if a scanner returned 0 alerts despite prior findings."""
    prior_scan_query: dict[str, object] = {
        "source_tool": normalized_tool,
        "status": "success",
        "raw_alert_count": {"$gt": 0},
    }
    prior_vuln_query: dict[str, object] = {"sources": normalized_tool}
    if canonical_host is not None:
        prior_scan_query["target_hosts"] = canonical_host
        prior_vuln_query["host"] = canonical_host

    prior_scan = await db["scan_runs"].find_one(prior_scan_query, {"_id": 1})
    prior_vuln = (
        None
        if prior_scan is not None
        else await db["vulnerabilities"].find_one(prior_vuln_query, {"_id": 1})
    )
    if prior_scan is None and prior_vuln is None:
        return None

    target_label = canonical_host or "this target"
    return (
        f"Scanner '{normalized_tool}' returned 0 alerts for '{target_label}' "
        "despite prior findings — verify scanner health."
    )


async def _ingest_single_scan(
    db: AsyncIOMotorDatabase,
    tool: str,
    raw_bytes: bytes,
    host_override: str | None = None,
    filename: str | None = None,
) -> tuple[str, DeduplicationResult, str | None]:
    """Normalize, enrich, deduplicate, and record a single scan_run document."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Uploaded scan file is empty.")

    normalized_tool = tool.strip().lower()
    canonical_host = (
        canonicalize_host(host_override)
        if host_override and host_override.strip()
        else None
    )

    findings = normalize_scan(tool=tool, raw_bytes=raw_bytes, host_override=host_override)

    health_warning: str | None = None
    if len(findings) == 0:
        health_warning = await _check_scanner_health_warning(
            db=db,
            normalized_tool=normalized_tool,
            canonical_host=canonical_host,
        )

    cves = [f.cve_id for f in findings if f.cve_id]
    intel_map = await enrich_cves(cves)
    dedup_result = await process_findings(db=db, findings=findings, intel_map=intel_map)

    if findings:
        target_hosts = sorted({f.host for f in findings})
    elif canonical_host is not None:
        target_hosts = [canonical_host]
    else:
        target_hosts = []

    target_host = canonical_host or (target_hosts[0] if target_hosts else None)

    scan_id = str(uuid4())
    scan_run = ScanRunInDB(
        scan_id=scan_id,
        source_tool=normalized_tool,
        ingested_at=datetime.now(timezone.utc),
        raw_alert_count=dedup_result.raw_alert_count,
        new_unique_count=dedup_result.new_unique_count,
        merged_duplicate_count=dedup_result.merged_duplicate_count,
        suppressed_count=dedup_result.suppressed_count,
        status="success",
        target_host=target_host,
        filename=filename,
        target_hosts=target_hosts,
    )
    await db["scan_runs"].insert_one(scan_run.model_dump())
    return scan_id, dedup_result, health_warning


@router.post("/ingest", response_model=IngestResponse)
async def ingest_scan(
    tool: str = Query(..., description="Scanner tool: zap | nuclei | trivy | sarif"),
    host: str | None = Query(default=None, description="Optional host override"),
    file: UploadFile = File(...),
) -> IngestResponse:
    """Ingest a raw scanner report, normalize, enrich, deduplicate, and persist."""
    if file.size is not None and file.size > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 25 MB upload limit.")

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 25 MB upload limit.")
    if not raw_bytes or not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded scan file is empty.")

    db = get_db()

    try:
        scan_id, dedup_result, health_warning = await _ingest_single_scan(
            db=db,
            tool=tool,
            raw_bytes=raw_bytes,
            host_override=host,
            filename=file.filename,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return IngestResponse(
        scan_id=scan_id,
        raw_alert_count=dedup_result.raw_alert_count,
        new_unique_count=dedup_result.new_unique_count,
        merged_duplicate_count=dedup_result.merged_duplicate_count,
        suppressed_count=dedup_result.suppressed_count,
        health_warning=health_warning,
    )


@router.post("/demo/load", response_model=IngestResponse)
async def load_demo_scans() -> IngestResponse:
    """Load and ingest all 4 sample_scans/ reports with host='localhost:3000'."""
    sample_dir = REPO_ROOT / "sample_scans"
    db = get_db()

    total_raw = 0
    total_new = 0
    total_merged = 0
    total_suppressed = 0
    last_scan_id = str(uuid4())

    for tool, filename in _DEMO_SCANS:
        file_path = sample_dir / filename
        if not file_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Sample scan file not found: {filename}",
            )
        raw_bytes = file_path.read_bytes()
        try:
            scan_id, dedup, _ = await _ingest_single_scan(
                db=db,
                tool=tool,
                raw_bytes=raw_bytes,
                host_override="localhost:3000" if tool == "sarif" else None,
                filename=filename,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        last_scan_id = scan_id
        total_raw += dedup.raw_alert_count
        total_new += dedup.new_unique_count
        total_merged += dedup.merged_duplicate_count
        total_suppressed += dedup.suppressed_count

    return IngestResponse(
        scan_id=last_scan_id,
        raw_alert_count=total_raw,
        new_unique_count=total_new,
        merged_duplicate_count=total_merged,
        suppressed_count=total_suppressed,
    )


@router.get("/scan-runs", response_model=list[ScanRunInDB])
async def list_scan_runs(
    response: Response,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    tool: str | None = Query(default=None),
) -> list[ScanRunInDB]:
    """Return recent scan ingestion audit logs sorted by ingested_at descending."""
    db = get_db()
    query: dict[str, object] = {}
    if tool is not None and tool.strip():
        query["source_tool"] = tool.strip().lower()

    total_count = await db["scan_runs"].count_documents(query)
    response.headers["X-Total-Count"] = str(total_count)

    docs = (
        await db["scan_runs"]
        .find(query, {"_id": 0})
        .sort("ingested_at", -1)
        .skip(offset)
        .limit(limit)
        .to_list(length=limit)
    )
    return [ScanRunInDB(**doc) for doc in docs]
