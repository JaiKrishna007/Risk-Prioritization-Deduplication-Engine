"""Path canonicalization & parser router (Frozen Checkpoint 1 Signature)."""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlparse

from app.models.vulnerability import NormalizedFinding, ScannerTool, SeverityLevel
from app.parsers.base import BaseParser
from app.parsers.nuclei import NucleiParser
from app.parsers.sarif import SarifParser
from app.parsers.trivy import TrivyParser
from app.parsers.zap import ZapParser

logger = logging.getLogger(__name__)

_PARSERS: dict[ScannerTool, BaseParser] = {
    "zap": ZapParser(),
    "nuclei": NucleiParser(),
    "trivy": TrivyParser(),
    "sarif": SarifParser(),
}

_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "MEDIUM": "MEDIUM",
    "MED": "MEDIUM",
    "MODERATE": "MEDIUM",
    "WARNING": "MEDIUM",
    "LOW": "LOW",
    "NOTE": "LOW",
    "INFO": "INFO",
    "INFORMATIONAL": "INFO",
    "NONE": "INFO",
    "UNKNOWN": "INFO",
}

_SEVERITY_CVSS_FALLBACK: dict[SeverityLevel, float] = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "INFO": 0.0,
}

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_SEGMENT_RE = re.compile(r"^\d+$")


def canonicalize_host(raw_host: str | None, raw_endpoint: str = "") -> str:
    """Lowercase host and map host.docker.internal / 127.0.0.1 to localhost (preserving port)."""
    candidate = (raw_host or "").strip()
    if not candidate and raw_endpoint:
        parsed = urlparse(raw_endpoint)
        if parsed.netloc:
            candidate = parsed.netloc
        elif "://" not in raw_endpoint and "/" in raw_endpoint:
            # Handle bare host/path without scheme (e.g. localhost:3000/api/v1)
            first_part = raw_endpoint.split("/", 1)[0]
            if "." in first_part or ":" in first_part or first_part.lower() == "localhost":
                candidate = first_part

    if "://" in candidate:
        netloc = urlparse(candidate).netloc
        if netloc:
            candidate = netloc

    candidate = candidate.strip().rstrip("/").lower()
    if not candidate:
        return "unknown-host"

    if ":" in candidate:
        hostname, port = candidate.rsplit(":", 1)
    else:
        hostname, port = candidate, ""

    if hostname in {"host.docker.internal", "127.0.0.1"}:
        hostname = "localhost"

    return f"{hostname}:{port}" if port else hostname


def canonicalize_path(raw_path: str | None, raw_endpoint: str = "") -> str:
    """Strip query/fragment/trailing slash and replace numeric & UUID segments with {id}."""
    path = (raw_path or "").strip()
    if not path and raw_endpoint:
        if "://" in raw_endpoint:
            path = urlparse(raw_endpoint).path
        else:
            # Strip query/fragment from non-URL paths
            path = raw_endpoint.split("?", 1)[0].split("#", 1)[0]
            # If raw_endpoint was bare host/path (e.g. localhost:3000/api/users/1)
            first_part, _, rest = path.partition("/")
            if rest and ("." in first_part or ":" in first_part or first_part.lower() == "localhost"):
                path = "/" + rest
    else:
        if "://" in path:
            path = urlparse(path).path
        else:
            path = path.split("?", 1)[0].split("#", 1)[0]

    # Collapse multiple slashes and normalize segments
    raw_segments = [seg for seg in path.split("/") if seg]
    norm_segments: list[str] = []
    for seg in raw_segments:
        if _NUMERIC_SEGMENT_RE.match(seg) or _UUID_SEGMENT_RE.match(seg):
            norm_segments.append("{id}")
        else:
            norm_segments.append(seg)

    if not norm_segments:
        return "/"
    return "/" + "/".join(norm_segments)


def normalize_severity(raw_severity: str | None) -> SeverityLevel:
    """Map scanner-specific severity string to SeverityLevel."""
    key = (raw_severity or "").strip().upper()
    return _SEVERITY_MAP.get(key, "INFO")


def _dedupe_evidence(items: Any) -> list[str]:
    """Deduplicate non-empty evidence strings while preserving order."""
    if not isinstance(items, list):
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in items:
        val = str(item).strip()
        if val and val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def normalize_scan(
    tool: str,
    raw_bytes: bytes,
    host_override: str | None = None,
) -> list[NormalizedFinding]:
    """Parse raw scanner bytes and return canonicalized NormalizedFinding items."""
    tool_key = (tool or "").strip().lower()
    if tool_key not in _PARSERS:
        raise ValueError(
            f"Unsupported scanner tool '{tool}'. Expected one of: {', '.join(sorted(_PARSERS))}"
        )

    scanner_tool: ScannerTool = tool_key  # type: ignore[assignment]
    parser = _PARSERS[scanner_tool]
    raw_items = parser.parse(raw_bytes)

    override_clean = host_override.strip() if host_override and host_override.strip() else None

    findings: list[NormalizedFinding] = []
    for idx, item in enumerate(raw_items):
        try:
            raw_endpoint = str(item.get("raw_endpoint") or "").strip() or "/"
            host = canonicalize_host(override_clean or item.get("host"), raw_endpoint)
            normalized_path = canonicalize_path(item.get("path"), raw_endpoint)
            severity = normalize_severity(item.get("severity"))

            raw_cvss = item.get("cvss_score")
            if raw_cvss is not None and not isinstance(raw_cvss, bool):
                cvss_score = max(0.0, min(10.0, float(raw_cvss)))
            else:
                cvss_score = _SEVERITY_CVSS_FALLBACK[severity]

            findings.append(
                NormalizedFinding(
                    source_tool=scanner_tool,
                    host=host,
                    normalized_path=normalized_path,
                    raw_endpoint=raw_endpoint,
                    cve_id=item.get("cve_id"),
                    cwe_id=item.get("cwe_id"),
                    rule_id=item.get("rule_id"),
                    title=str(item.get("title") or "Untitled Finding").strip(),
                    description=str(item.get("description") or "").strip(),
                    severity=severity,
                    cvss_score=cvss_score,
                    evidence=_dedupe_evidence(item.get("evidence")),
                    low_confidence=bool(item.get("low_confidence", False)),
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Skipping unnormalizable finding from '%s' at index %d: %s",
                scanner_tool,
                idx,
                exc,
            )

    return findings
