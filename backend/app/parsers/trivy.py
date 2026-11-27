"""Trivy JSON vulnerability report parser."""

from __future__ import annotations

import logging
from typing import Any

from app.parsers.base import BaseParser

logger = logging.getLogger(__name__)


def _extract_trivy_cvss(cvss_obj: Any) -> float | None:
    """Extract numeric CVSS v3 (preferred) or v2 score from Trivy CVSS map."""
    if not isinstance(cvss_obj, dict):
        return None

    # Prefer NVD V3Score when multiple sources are present
    ordered_sources: list[dict[str, Any]] = []
    if isinstance(cvss_obj.get("nvd"), dict):
        ordered_sources.append(cvss_obj["nvd"])
    for key, val in cvss_obj.items():
        if key != "nvd" and isinstance(val, dict):
            ordered_sources.append(val)

    for score_key in ("V3Score", "V2Score"):
        for src in ordered_sources:
            raw_score = src.get(score_key)
            if raw_score is not None and not isinstance(raw_score, bool):
                try:
                    score = float(raw_score)
                    if 0.0 <= score <= 10.0:
                        return score
                except (TypeError, ValueError):
                    continue
    return None


class TrivyParser(BaseParser):
    """Parser for Trivy JSON scan reports."""

    tool_name = "trivy"

    def parse(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse Trivy JSON bytes into intermediate finding dicts."""
        root = self.load_json_root(raw_bytes)
        if not isinstance(root, dict) or "Results" not in root:
            raise ValueError("Invalid Trivy JSON: root must be an object containing 'Results'")

        results = root["Results"]
        if not isinstance(results, list):
            raise ValueError("Invalid Trivy JSON: 'Results' must be a list")

        artifact_name = str(root.get("ArtifactName") or "").strip()
        findings: list[dict[str, Any]] = []

        for res_idx, result in enumerate(results):
            if not isinstance(result, dict):
                logger.warning("Skipping malformed Trivy result at index %d: expected dict", res_idx)
                continue

            target = str(result.get("Target") or artifact_name or "").strip()
            vulns = result.get("Vulnerabilities")
            if vulns is None:
                continue
            if not isinstance(vulns, list):
                logger.warning(
                    "Skipping malformed Trivy Vulnerabilities in target '%s': expected list", target
                )
                continue

            for vuln_idx, vuln in enumerate(vulns):
                if not isinstance(vuln, dict):
                    logger.warning(
                        "Skipping malformed Trivy vulnerability at result=%d index=%d",
                        res_idx,
                        vuln_idx,
                    )
                    continue
                try:
                    findings.append(self._parse_vuln(vuln, artifact_name, target))
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Skipping malformed Trivy vulnerability at result=%d index=%d: %s",
                        res_idx,
                        vuln_idx,
                        exc,
                    )
        return findings

    def _parse_vuln(
        self, vuln: dict[str, Any], artifact_name: str, target: str
    ) -> dict[str, Any]:
        """Convert a single Trivy vulnerability dict into an intermediate finding."""
        vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
        if not vuln_id:
            raise ValueError("Trivy vulnerability missing 'VulnerabilityID'")

        pkg_name = str(vuln.get("PkgName") or "").strip()
        installed = str(vuln.get("InstalledVersion") or "").strip()
        fixed = str(vuln.get("FixedVersion") or "").strip()

        upper_id = vuln_id.upper()
        cve_id = upper_id if upper_id.startswith("CVE-") else None
        rule_id = vuln_id if cve_id is None else vuln_id

        cwe_id: str | None = None
        cwe_ids = vuln.get("CweIDs")
        if isinstance(cwe_ids, list):
            for item in cwe_ids:
                val = str(item or "").strip().upper()
                if val.startswith("CWE-"):
                    cwe_id = val
                    break

        title = str(vuln.get("Title") or "").strip()
        if not title:
            title = f"{vuln_id} in {pkg_name}" if pkg_name else vuln_id

        evidence: list[str] = []
        if pkg_name:
            pkg_str = f"{pkg_name}@{installed}" if installed else pkg_name
            if fixed:
                evidence.append(f"Package: {pkg_str} (FixedVersion: {fixed})")
            else:
                evidence.append(f"Package: {pkg_str} (no fixed version)")

        host = artifact_name or target or "unknown-host"
        path = target or (f"/{pkg_name}" if pkg_name else "/")
        raw_endpoint = f"{target} ({pkg_name}@{installed})" if (target and pkg_name) else (target or pkg_name)

        return {
            "raw_endpoint": raw_endpoint,
            "host": host,
            "path": path,
            "cve_id": cve_id,
            "cwe_id": cwe_id,
            "rule_id": rule_id,
            "title": title,
            "description": str(vuln.get("Description") or "").strip(),
            "severity": str(vuln.get("Severity") or "INFO").strip(),
            "cvss_score": _extract_trivy_cvss(vuln.get("CVSS")),
            "evidence": evidence,
            "low_confidence": False,
        }
