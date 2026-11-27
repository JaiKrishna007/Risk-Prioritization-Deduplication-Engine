"""Nuclei JSON and JSONL report parser."""

from __future__ import annotations

import json
import logging
from typing import Any

from app.parsers.base import BaseParser

logger = logging.getLogger(__name__)


def _first_identifier(value: Any, prefix: str) -> str | None:
    """Normalize a Nuclei CVE/CWE string or list into a single uppercase identifier."""
    candidate: str | None = None
    if isinstance(value, list):
        for item in value:
            if item is not None and str(item).strip():
                candidate = str(item).strip()
                break
    elif isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if parts:
            candidate = parts[0]

    if not candidate:
        return None
    upper = candidate.upper()
    if upper.startswith(prefix):
        return upper
    return f"{prefix}{upper}"


def _parse_cvss(value: Any) -> float | None:
    """Parse a numeric CVSS score if present and valid."""
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if 0.0 <= score <= 10.0:
        return score
    return None


class NucleiParser(BaseParser):
    """Parser for Nuclei JSON array and JSONL (newline-delimited) scan reports."""

    tool_name = "nuclei"

    def parse(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse Nuclei JSON or JSONL bytes into intermediate finding dicts."""
        text = self.decode_utf8(raw_bytes).strip()
        if not text:
            raise ValueError("Empty Nuclei payload")

        entries = self._load_entries(text)
        findings: list[dict[str, Any]] = []
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                logger.warning("Skipping malformed Nuclei entry at index %d: expected dict", idx)
                continue
            try:
                findings.append(self._parse_entry(entry))
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping malformed Nuclei entry at index %d: %s", idx, exc)
        return findings

    def _load_entries(self, text: str) -> list[Any]:
        """Load entries from a JSON array, single JSON object, or JSONL stream."""
        if text.startswith("["):
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid Nuclei JSON array: {exc}") from exc
            if not isinstance(data, list):
                raise ValueError("Invalid Nuclei JSON: expected array")
            return data

        if text.startswith("{"):
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    return [data]
                raise ValueError("Invalid Nuclei JSON root")
            except json.JSONDecodeError:
                # Fall through to JSONL parsing
                pass

            entries: list[Any] = []
            valid_lines = 0
            for line_no, raw_line in enumerate(text.splitlines(), start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                    entries.append(parsed)
                    if isinstance(parsed, dict):
                        valid_lines += 1
                except json.JSONDecodeError as exc:
                    logger.warning("Skipping malformed Nuclei JSONL line %d: %s", line_no, exc)

            if valid_lines == 0:
                raise ValueError("Invalid Nuclei JSONL payload: no valid JSON objects found")
            return entries

        raise ValueError("Invalid Nuclei root payload: expected JSON array, object, or JSONL")

    def _parse_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Convert a single Nuclei finding dict into an intermediate finding."""
        info = entry.get("info")
        if not isinstance(info, dict):
            raise ValueError("Nuclei entry missing 'info' object")

        template_id = str(entry.get("template-id") or "").strip() or None
        title = str(info.get("name") or template_id or "").strip()
        if not title:
            raise ValueError("Nuclei entry missing both 'info.name' and 'template-id'")

        raw_endpoint = str(
            entry.get("matched-at") or entry.get("url") or entry.get("host") or ""
        ).strip()
        if not raw_endpoint:
            raise ValueError("Nuclei entry missing 'matched-at', 'url', and 'host'")

        classification = info.get("classification")
        if not isinstance(classification, dict):
            classification = {}

        cve_id = _first_identifier(classification.get("cve-id"), "CVE-")
        cwe_id = _first_identifier(classification.get("cwe-id"), "CWE-")
        cvss_score = _parse_cvss(classification.get("cvss-score"))

        evidence: list[str] = []
        extracted = entry.get("extracted-results")
        if isinstance(extracted, list):
            for item in extracted:
                val = str(item).strip()
                if val:
                    evidence.append(val)
        elif isinstance(extracted, str) and extracted.strip():
            evidence.append(extracted.strip())

        curl_cmd = entry.get("curl-command")
        if isinstance(curl_cmd, str) and curl_cmd.strip():
            evidence.append(curl_cmd.strip())

        metadata = info.get("metadata")
        low_confidence = False
        if isinstance(metadata, dict):
            conf = str(metadata.get("confidence") or "").strip().lower()
            low_confidence = conf == "low"

        return {
            "raw_endpoint": raw_endpoint,
            "host": str(entry.get("host") or "").strip() or None,
            "cve_id": cve_id,
            "cwe_id": cwe_id,
            "rule_id": template_id,
            "title": title,
            "description": str(info.get("description") or "").strip(),
            "severity": str(info.get("severity") or "INFO").strip(),
            "cvss_score": cvss_score,
            "evidence": evidence,
            "low_confidence": low_confidence,
        }
