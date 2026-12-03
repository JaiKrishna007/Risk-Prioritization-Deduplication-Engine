"""OWASP ZAP JSON report parser."""

from __future__ import annotations

import logging
import re
from typing import Any

from app.parsers.base import BaseParser

logger = logging.getLogger(__name__)

_HTML_TAG_RE = re.compile(r"<[^>]+>")

_ZAP_RISK_CODE_MAP: dict[str, str] = {
    "4": "CRITICAL",
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
}

_ZAP_LOW_CONFIDENCE_VALUES = {"low", "1", "0", "false positive"}

_ZAP_PLUGIN_CWE_FALLBACK: dict[str, str] = {
    "40012": "CWE-79",  # Cross Site Scripting (Reflected)
    "40014": "CWE-79",  # Cross Site Scripting (Persistent)
    "40016": "CWE-79",  # Cross Site Scripting (Persistent) - Prime
    "40017": "CWE-79",  # Cross Site Scripting (Persistent) - Spider
    "40018": "CWE-89",  # SQL Injection
}

_ZAP_TITLE_CWE_FALLBACK: dict[str, str] = {
    "cross site scripting (reflected)": "CWE-79",
    "cross site scripting (persistent)": "CWE-79",
    "cross site scripting (dom based)": "CWE-79",
}


def _strip_html(text: str) -> str:
    """Remove HTML tags from ZAP description text and collapse whitespace."""
    cleaned = _HTML_TAG_RE.sub(" ", text)
    return " ".join(cleaned.split())


def _extract_zap_severity(alert: dict[str, Any]) -> str:
    """Map ZAP riskcode or riskdesc to a raw severity string."""
    riskcode = str(alert.get("riskcode", "")).strip()
    if riskcode in _ZAP_RISK_CODE_MAP:
        return _ZAP_RISK_CODE_MAP[riskcode]

    riskdesc = str(alert.get("riskdesc", "")).strip()
    if riskdesc:
        first_word = riskdesc.split("(")[0].strip().upper()
        if first_word in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return first_word
        if first_word.startswith("INFO"):
            return "INFO"
    return "INFO"


def _is_low_confidence(alert: dict[str, Any]) -> bool:
    """Return True if ZAP reports Low/1/0/False Positive confidence."""
    conf = alert.get("confidence")
    if conf is not None and str(conf).strip() != "":
        return str(conf).strip().lower() in _ZAP_LOW_CONFIDENCE_VALUES

    riskdesc = str(alert.get("riskdesc", ""))
    if "(" in riskdesc and ")" in riskdesc:
        inner = riskdesc.split("(", 1)[1].split(")", 1)[0].strip().lower()
        return inner in _ZAP_LOW_CONFIDENCE_VALUES
    return False


class ZapParser(BaseParser):
    """Parser for OWASP ZAP JSON scan reports."""

    tool_name = "zap"

    def parse(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse OWASP ZAP JSON bytes into intermediate finding dicts."""
        root = self.load_json_root(raw_bytes)
        if not isinstance(root, dict) or "site" not in root:
            raise ValueError("Invalid ZAP JSON: root must be an object containing 'site'")

        sites = root["site"]
        if isinstance(sites, dict):
            sites = [sites]
        if not isinstance(sites, list):
            raise ValueError("Invalid ZAP JSON: 'site' must be a list or object")

        findings: list[dict[str, Any]] = []
        for site_idx, site in enumerate(sites):
            if not isinstance(site, dict):
                logger.warning("Skipping malformed ZAP site at index %d: expected dict", site_idx)
                continue

            site_name = str(site.get("@name") or "").strip()
            alerts = site.get("alerts")
            if alerts is None:
                continue
            if not isinstance(alerts, list):
                logger.warning("Skipping malformed ZAP alerts in site %s: expected list", site_name)
                continue

            for alert_idx, alert in enumerate(alerts):
                if not isinstance(alert, dict):
                    logger.warning(
                        "Skipping malformed ZAP alert at site=%d index=%d", site_idx, alert_idx
                    )
                    continue
                try:
                    findings.extend(self._parse_alert(alert, site_name))
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Skipping malformed ZAP alert at site=%d index=%d: %s",
                        site_idx,
                        alert_idx,
                        exc,
                    )
        return findings

    def _parse_alert(self, alert: dict[str, Any], site_name: str) -> list[dict[str, Any]]:
        """Convert a single ZAP alert (and its instances) into finding dicts."""
        title = str(alert.get("name") or alert.get("alert") or "").strip()
        if not title:
            raise ValueError("ZAP alert missing 'name'/'alert' title")

        plugin_id = alert.get("pluginid") or alert.get("alertRef")
        rule_id = f"zap-{plugin_id}" if plugin_id is not None and str(plugin_id).strip() else None

        raw_cwe = str(alert.get("cweid") or "").strip()
        cwe_id: str | None = None
        if raw_cwe and raw_cwe not in {"-1", "0"}:
            cwe_id = raw_cwe if raw_cwe.upper().startswith("CWE-") else f"CWE-{raw_cwe}"
        elif plugin_id is not None and str(plugin_id).strip() in _ZAP_PLUGIN_CWE_FALLBACK:
            cwe_id = _ZAP_PLUGIN_CWE_FALLBACK[str(plugin_id).strip()]
        elif title.lower() in _ZAP_TITLE_CWE_FALLBACK:
            cwe_id = _ZAP_TITLE_CWE_FALLBACK[title.lower()]

        description = _strip_html(str(alert.get("desc") or ""))
        severity = _extract_zap_severity(alert)
        low_confidence = _is_low_confidence(alert)

        alert_evidence: list[str] = []
        for key in ("evidence", "otherinfo"):
            val = _strip_html(str(alert.get(key) or "")).strip()
            if val:
                alert_evidence.append(val)

        instances = alert.get("instances")
        if not isinstance(instances, list) or len(instances) == 0:
            raw_endpoint = str(alert.get("uri") or alert.get("url") or site_name).strip()
            if not raw_endpoint:
                raise ValueError("ZAP alert missing endpoint URI")
            return [
                {
                    "raw_endpoint": raw_endpoint,
                    "host": site_name or None,
                    "cve_id": None,
                    "cwe_id": cwe_id,
                    "rule_id": rule_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "cvss_score": None,
                    "evidence": list(alert_evidence),
                    "low_confidence": low_confidence,
                }
            ]

        results: list[dict[str, Any]] = []
        for idx, inst in enumerate(instances):
            if not isinstance(inst, dict):
                logger.warning("Skipping malformed ZAP instance %d for alert '%s'", idx, title)
                continue

            uri = str(inst.get("uri") or inst.get("url") or site_name).strip()
            if not uri:
                logger.warning("Skipping ZAP instance %d with empty URI for alert '%s'", idx, title)
                continue

            inst_evidence: list[str] = []
            for key in ("evidence", "attack", "otherinfo"):
                val = str(inst.get(key) or "").strip()
                if val:
                    inst_evidence.append(val)
            if not inst_evidence and alert_evidence:
                inst_evidence = list(alert_evidence)

            results.append(
                {
                    "raw_endpoint": uri,
                    "host": site_name or None,
                    "cve_id": None,
                    "cwe_id": cwe_id,
                    "rule_id": rule_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "cvss_score": None,
                    "evidence": inst_evidence,
                    "low_confidence": low_confidence,
                }
            )
        return results
