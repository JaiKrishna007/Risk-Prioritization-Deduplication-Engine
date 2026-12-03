"""EPSS and CISA KEV threat intelligence enrichment with offline fallback."""

import json
import logging
import time
from pathlib import Path

import httpx
from pydantic import BaseModel

from app.config import settings

logger = logging.getLogger(__name__)

_KEV_CACHE_TTL_SECONDS = 3600.0
_kev_cache: set[str] | None = None
_kev_cache_timestamp: float = 0.0
_threat_overrides: dict[str, "ThreatIntel"] = {}


class ThreatIntel(BaseModel):
    """Threat intelligence enrichment data for a CVE."""

    epss_score: float = 0.0
    in_cisa_kev: bool = False


def clear_kev_cache() -> None:
    """Reset the in-memory CISA KEV cache (useful for testing)."""
    global _kev_cache, _kev_cache_timestamp
    _kev_cache = None
    _kev_cache_timestamp = 0.0


def set_threat_override(cve_id: str, epss_score: float, in_cisa_kev: bool) -> None:
    """Inject an in-memory threat override for live threat-spike simulation."""
    key = cve_id.strip().upper()
    if key:
        _threat_overrides[key] = ThreatIntel(
            epss_score=max(0.0, min(1.0, float(epss_score))),
            in_cisa_kev=bool(in_cisa_kev),
        )


def clear_threat_overrides() -> int:
    """Clear all in-memory threat overrides and return how many were cleared."""
    count = len(_threat_overrides)
    _threat_overrides.clear()
    return count


def get_vulnrichment_map() -> dict[str, tuple[str, str]]:
    """Load CISA Vulnrichment automatability & technical_impact from fallback_data/."""
    path = settings.fallback_dir / "vulnrichment_snapshot.json"
    payload = _load_json_file(path)
    result: dict[str, tuple[str, str]] = {}
    if not isinstance(payload, dict):
        return result
    cves = payload.get("cves")
    if not isinstance(cves, dict):
        return result
    for cve, meta in cves.items():
        if isinstance(cve, str) and isinstance(meta, dict):
            auto = str(meta.get("automatability", "no")).strip().lower()
            impact = str(meta.get("technical_impact", "partial")).strip().lower()
            result[cve.strip().upper()] = (
                auto if auto in {"yes", "no"} else "no",
                impact if impact in {"total", "partial"} else "partial",
            )
    return result


def _load_json_file(path: Path) -> object:
    """Read and parse a JSON file safely, returning None on failure."""
    try:
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Failed to read fallback JSON %s: %s", path, exc)
        return None


def _parse_epss_payload(payload: object) -> dict[str, float]:
    """Parse EPSS scores from either FIRST API format or flat snapshot dict."""
    scores: dict[str, float] = {}
    if not isinstance(payload, dict):
        return scores

    # FIRST API format: {"data": [{"cve": "CVE-...", "epss": "0.95"}]}
    data = payload.get("data")
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            cve = entry.get("cve")
            epss_raw = entry.get("epss")
            if isinstance(cve, str) and epss_raw is not None:
                try:
                    scores[cve.strip().upper()] = max(0.0, min(1.0, float(epss_raw)))
                except (TypeError, ValueError):
                    continue
        return scores

    # Flat snapshot format: {"CVE-2021-44228": 0.97} or {"CVE-...": {"epss": 0.97}}
    for key, value in payload.items():
        if not isinstance(key, str) or not key.upper().startswith("CVE-"):
            continue
        raw_val = value.get("epss") if isinstance(value, dict) else value
        try:
            scores[key.strip().upper()] = max(0.0, min(1.0, float(raw_val)))
        except (TypeError, ValueError):
            continue

    return scores


def _parse_kev_payload(payload: object) -> set[str]:
    """Parse CISA KEV CVE IDs from CISA catalog JSON or simplified snapshot."""
    kev_cves: set[str] = set()
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, str) and item.strip():
                kev_cves.add(item.strip().upper())
        return kev_cves

    if not isinstance(payload, dict):
        return kev_cves

    vulns = payload.get("vulnerabilities")
    if isinstance(vulns, list):
        for entry in vulns:
            if isinstance(entry, dict):
                cve_id = entry.get("cveID") or entry.get("cve")
                if isinstance(cve_id, str) and cve_id.strip():
                    kev_cves.add(cve_id.strip().upper())
        return kev_cves

    cves = payload.get("cves")
    if isinstance(cves, list):
        for item in cves:
            if isinstance(item, str) and item.strip():
                kev_cves.add(item.strip().upper())
    return kev_cves


def _load_epss_fallback(cves: list[str]) -> dict[str, float]:
    """Load EPSS scores from local fallback snapshot."""
    fallback_path = settings.fallback_dir / "epss_snapshot.json"
    payload = _load_json_file(fallback_path)
    all_scores = _parse_epss_payload(payload)
    return {cve: all_scores.get(cve, 0.0) for cve in cves}


def _load_kev_fallback() -> set[str]:
    """Load CISA KEV CVE set from local fallback snapshot."""
    fallback_path = settings.fallback_dir / "cisa_kev_snapshot.json"
    payload = _load_json_file(fallback_path)
    return _parse_kev_payload(payload)


async def fetch_epss_scores(
    cves: list[str],
    client: httpx.AsyncClient | None = None,
) -> dict[str, float]:
    """Batch-fetch EPSS scores from FIRST API with automatic offline fallback."""
    unique_cves = sorted({cve.strip().upper() for cve in cves if cve and cve.strip()})
    if not unique_cves:
        return {}

    results: dict[str, float] = {}
    batch_size = 50
    owns_client = client is None
    active_client = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)

    try:
        for idx in range(0, len(unique_cves), batch_size):
            batch = unique_cves[idx : idx + batch_size]
            resp = await active_client.get(
                settings.epss_api_url,
                params={"cve": ",".join(batch)},
            )
            resp.raise_for_status()
            parsed = _parse_epss_payload(resp.json())
            results.update(parsed)
        return {cve: results.get(cve, 0.0) for cve in unique_cves}
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("EPSS API lookup failed (%s); falling back to local snapshot.", exc)
        return _load_epss_fallback(unique_cves)
    finally:
        if owns_client:
            await active_client.aclose()


async def fetch_cisa_kev_set(client: httpx.AsyncClient | None = None) -> set[str]:
    """Fetch and cache CISA KEV CVE IDs with automatic offline fallback."""
    global _kev_cache, _kev_cache_timestamp

    now = time.monotonic()
    if _kev_cache is not None and (now - _kev_cache_timestamp) < _KEV_CACHE_TTL_SECONDS:
        return _kev_cache

    owns_client = client is None
    active_client = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)

    try:
        resp = await active_client.get(settings.cisa_kev_url)
        resp.raise_for_status()
        kev_set = _parse_kev_payload(resp.json())
        _kev_cache = kev_set
        _kev_cache_timestamp = now
        return kev_set
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("CISA KEV fetch failed (%s); falling back to local snapshot.", exc)
        kev_set = _load_kev_fallback()
        _kev_cache = kev_set
        _kev_cache_timestamp = now
        return kev_set
    finally:
        if owns_client:
            await active_client.aclose()


async def enrich_cves(cves: list[str]) -> dict[str, ThreatIntel]:
    """Enrich a list of CVE IDs with EPSS scores and CISA KEV membership."""
    unique_cves = sorted({cve.strip().upper() for cve in cves if cve and cve.strip()})
    if not unique_cves:
        return {}

    async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
        epss_map = await fetch_epss_scores(unique_cves, client=client)
        kev_set = await fetch_cisa_kev_set(client=client)

    enriched: dict[str, ThreatIntel] = {}
    for cve in unique_cves:
        base = ThreatIntel(
            epss_score=epss_map.get(cve, 0.0),
            in_cisa_kev=(cve in kev_set),
        )
        override = _threat_overrides.get(cve)
        if override is not None:
            enriched[cve] = ThreatIntel(
                epss_score=max(base.epss_score, override.epss_score),
                in_cisa_kev=(base.in_cisa_kev or override.in_cisa_kev),
            )
        else:
            enriched[cve] = base
    return enriched
