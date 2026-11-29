"""Safe read-only active HTTP verification probe for vulnerability endpoints."""

import logging

import httpx
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo import ReturnDocument

from app.models.vulnerability import ActiveVerificationStatus
from app.services.confidence import compute_confidence

logger = logging.getLogger(__name__)

_PROBE_TIMEOUT_SECONDS = 4.0
_CONFIRMED_CODES = {200, 301, 302}
_DISPROVED_CODES = {404, 410}
_INCONCLUSIVE_CODES = {403, 429}


def _is_http_probeable(host: str, normalized_path: str, raw_endpoint: str) -> bool:
    """Return True if the target represents an HTTP-reachable host and path."""
    clean_host = (host or "").strip()
    clean_path = (normalized_path or "").strip()
    clean_raw = (raw_endpoint or "").strip().lower()

    if not clean_host or not clean_path.startswith("/"):
        return False
    if clean_raw.startswith(("file://", "docker://", "pkg:")):
        return False
    if any(ch.isspace() for ch in clean_host) or any(ch.isspace() for ch in clean_path):
        return False
    return True


async def _probe_endpoint(
    url: str,
    client: httpx.AsyncClient | None = None,
) -> tuple[ActiveVerificationStatus, int, str]:
    """Perform a safe read-only HEAD/GET probe and return (status, delta, note)."""
    owns_client = client is None
    active_client = client or httpx.AsyncClient(
        timeout=_PROBE_TIMEOUT_SECONDS,
        follow_redirects=False,
    )

    try:
        response = await active_client.head(url)
        if response.status_code in {405, 501}:
            response = await active_client.get(url)

        code = response.status_code
        if code in _CONFIRMED_CODES:
            return (
                "confirmed",
                20,
                f"Read-only probe to {url} returned HTTP {code} (endpoint reachable).",
            )
        if code in _DISPROVED_CODES:
            return (
                "disproved",
                -25,
                f"Read-only probe to {url} returned HTTP {code} (endpoint not found).",
            )
        if code in _INCONCLUSIVE_CODES:
            return (
                "inconclusive",
                0,
                f"Read-only probe to {url} returned HTTP {code} (WAF/rate-limit/auth).",
            )
        return (
            "inconclusive",
            0,
            f"Read-only probe to {url} returned HTTP {code} (inconclusive).",
        )
    except (httpx.HTTPError, ValueError) as exc:
        logger.info("Active verification probe to %s inconclusive: %s", url, exc)
        return (
            "inconclusive",
            0,
            f"Read-only probe to {url} failed ({type(exc).__name__}).",
        )
    finally:
        if owns_client:
            await active_client.aclose()


async def verify_vulnerability(
    db: AsyncIOMotorDatabase,
    vuln_oid: ObjectId,
    client: httpx.AsyncClient | None = None,
) -> dict | None:
    """Run safe active verification on a vulnerability and update confidence in MongoDB."""
    doc = await db["vulnerabilities"].find_one({"_id": vuln_oid})
    if doc is None:
        return None

    host = str(doc.get("host", "")).strip()
    normalized_path = str(doc.get("normalized_path", "")).strip()
    raw_endpoint = str(doc.get("raw_endpoint", "")).strip()

    if not _is_http_probeable(host, normalized_path, raw_endpoint):
        verif_status: ActiveVerificationStatus = "inconclusive"
        delta = 0
        note = "Non-HTTP endpoint or missing host; active HTTP probe skipped."
    else:
        target_url = f"http://{host}{normalized_path}"
        verif_status, delta, note = await _probe_endpoint(target_url, client=client)

    conf_score, conf_bucket = compute_confidence(
        sources=doc.get("sources", []),
        evidence=doc.get("evidence", []),
        severity=doc.get("severity", "INFO"),
        low_confidence_flag=bool(doc.get("low_confidence_flag", False)),
        in_cisa_kev=bool(doc.get("in_cisa_kev", False)),
        epss_score=float(doc.get("epss_score", 0.0)),
        active_verification_delta=delta,
    )

    updated = await db["vulnerabilities"].find_one_and_update(
        {"_id": vuln_oid},
        {
            "$set": {
                "active_verification_status": verif_status,
                "active_verification_note": note,
                "confidence_score": conf_score,
                "confidence_bucket": conf_bucket,
            }
        },
        return_document=ReturnDocument.AFTER,
    )
    return updated
