"""SARIF 2.1.0 report parser (Semgrep)."""

from __future__ import annotations

import logging
import re
from typing import Any

from app.parsers.base import BaseParser

logger = logging.getLogger(__name__)

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

_SARIF_LEVEL_MAP: dict[str, str] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "INFO",
}


def _extract_cwe_from_rule(rule: dict[str, Any]) -> str | None:
    """Extract first CWE-NNN identifier from SARIF rule properties.cwe or tags."""
    props = rule.get("properties")
    if not isinstance(props, dict):
        return None

    candidates: list[str] = []
    cwe_val = props.get("cwe")
    if isinstance(cwe_val, list):
        candidates.extend(str(item) for item in cwe_val if item is not None)
    elif isinstance(cwe_val, str):
        candidates.append(cwe_val)

    tags = props.get("tags")
    if isinstance(tags, list):
        candidates.extend(str(item) for item in tags if item is not None)

    for text in candidates:
        match = _CWE_RE.search(text)
        if match:
            return match.group(0).upper()
    return None


def _extract_sarif_cvss(rule: dict[str, Any]) -> float | None:
    """Extract numeric security-severity from SARIF rule properties if present."""
    props = rule.get("properties")
    if not isinstance(props, dict):
        return None
    raw = props.get("security-severity")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        score = float(raw)
        if 0.0 <= score <= 10.0:
            return score
    except (TypeError, ValueError):
        return None
    return None


def _is_sarif_low_confidence(result: dict[str, Any], rule: dict[str, Any]) -> bool:
    """Return True if Semgrep metadata.confidence is 'LOW' on result or rule."""
    for obj in (result, rule):
        props = obj.get("properties")
        if not isinstance(props, dict):
            continue
        meta = props.get("metadata")
        if isinstance(meta, dict):
            conf = str(meta.get("confidence") or "").strip().lower()
            if conf == "low":
                return True
    return False


class SarifParser(BaseParser):
    """Parser for SARIF 2.1.0 scan reports (e.g., Semgrep)."""

    tool_name = "sarif"

    def parse(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse SARIF 2.1.0 JSON bytes into intermediate finding dicts."""
        root = self.load_json_root(raw_bytes)
        if not isinstance(root, dict) or "runs" not in root:
            raise ValueError("Invalid SARIF payload: root must be an object containing 'runs'")

        runs = root["runs"]
        if not isinstance(runs, list):
            raise ValueError("Invalid SARIF payload: 'runs' must be a list")

        findings: list[dict[str, Any]] = []
        for run_idx, run in enumerate(runs):
            if not isinstance(run, dict):
                logger.warning("Skipping malformed SARIF run at index %d: expected dict", run_idx)
                continue

            rules_by_id = self._build_rule_map(run)
            results = run.get("results")
            if results is None:
                continue
            if not isinstance(results, list):
                logger.warning("Skipping malformed SARIF results in run %d: expected list", run_idx)
                continue

            for res_idx, result in enumerate(results):
                if not isinstance(result, dict):
                    logger.warning(
                        "Skipping malformed SARIF result at run=%d index=%d", run_idx, res_idx
                    )
                    continue
                try:
                    findings.append(self._parse_result(result, rules_by_id))
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Skipping malformed SARIF result at run=%d index=%d: %s",
                        run_idx,
                        res_idx,
                        exc,
                    )
        return findings

    @staticmethod
    def _build_rule_map(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """Index SARIF driver and extension rules by rule ID."""
        rule_map: dict[str, dict[str, Any]] = {}
        tool = run.get("tool")
        if not isinstance(tool, dict):
            return rule_map

        sources: list[dict[str, Any]] = []
        driver = tool.get("driver")
        if isinstance(driver, dict):
            sources.append(driver)
        extensions = tool.get("extensions")
        if isinstance(extensions, list):
            sources.extend(ext for ext in extensions if isinstance(ext, dict))

        for src in sources:
            rules = src.get("rules")
            if not isinstance(rules, list):
                continue
            for rule in rules:
                if isinstance(rule, dict) and rule.get("id"):
                    rule_map[str(rule["id"])] = rule
        return rule_map

    def _parse_result(
        self, result: dict[str, Any], rules_by_id: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        """Convert a single SARIF result object into an intermediate finding dict."""
        rule_id = str(result.get("ruleId") or "").strip() or None
        rule = rules_by_id.get(rule_id or "", {})

        msg_obj = result.get("message")
        message_text = str(msg_obj.get("text") or "").strip() if isinstance(msg_obj, dict) else ""

        short_desc = rule.get("shortDescription")
        full_desc = rule.get("fullDescription")
        short_text = str(short_desc.get("text") or "").strip() if isinstance(short_desc, dict) else ""
        full_text = str(full_desc.get("text") or "").strip() if isinstance(full_desc, dict) else ""

        title = short_text or str(rule.get("name") or "").strip() or rule_id or message_text
        if not title:
            raise ValueError("SARIF result missing ruleId, rule name, and message")

        description = message_text or full_text

        level = str(result.get("level") or "").strip().lower()
        if not level:
            default_cfg = rule.get("defaultConfiguration")
            if isinstance(default_cfg, dict):
                level = str(default_cfg.get("level") or "").strip().lower()
        severity = _SARIF_LEVEL_MAP.get(level, "INFO")

        cvss_score = _extract_sarif_cvss(rule)
        if cvss_score is not None and cvss_score >= 9.0 and severity == "HIGH":
            severity = "CRITICAL"

        uri = ""
        start_line: int | None = None
        evidence: list[str] = []

        locations = result.get("locations")
        if isinstance(locations, list) and locations:
            first_loc = locations[0]
            if isinstance(first_loc, dict):
                phys = first_loc.get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict):
                        uri = str(art.get("uri") or "").strip()
                    region = phys.get("region")
                    if isinstance(region, dict):
                        raw_line = region.get("startLine")
                        if isinstance(raw_line, int):
                            start_line = raw_line
                        snippet = region.get("snippet")
                        if isinstance(snippet, dict):
                            snip_text = str(snippet.get("text") or "").strip()
                            if snip_text:
                                evidence.append(snip_text)

        raw_endpoint = f"{uri}:{start_line}" if (uri and start_line is not None) else (uri or rule_id or "/")
        path = uri or "/"

        return {
            "raw_endpoint": raw_endpoint,
            "host": "local-repo",
            "path": path,
            "cve_id": None,
            "cwe_id": _extract_cwe_from_rule(rule),
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "severity": severity,
            "cvss_score": cvss_score,
            "evidence": evidence,
            "low_confidence": _is_sarif_low_confidence(result, rule),
        }
