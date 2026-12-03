"""Tests for host/path canonicalization, CVSS fallback, and all 4 scanner parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.normalizer import (
    canonicalize_host,
    canonicalize_path,
    normalize_scan,
    normalize_severity,
)

SAMPLE_SCANS_DIR = Path(__file__).resolve().parents[2] / "sample_scans"


class TestCanonicalization:
    def test_host_canonicalization_maps_docker_and_loopback_preserving_port(self):
        assert canonicalize_host("host.docker.internal:3000") == "localhost:3000"
        assert canonicalize_host("127.0.0.1:8080") == "localhost:8080"
        assert canonicalize_host("https://HOST.DOCKER.INTERNAL/api/v1") == "localhost"
        assert canonicalize_host("http://127.0.0.1/") == "localhost"
        assert canonicalize_host(None, "http://127.0.0.1:3000/rest/user/login") == "localhost:3000"
        assert canonicalize_host("API.Example.COM:8443/") == "api.example.com:8443"

    def test_path_canonicalization_strips_query_slash_and_normalizes_ids(self):
        assert canonicalize_path("/api/users/42?verbose=true#top") == "/api/users/{id}"
        assert canonicalize_path("/api/users/42/orders/999/") == "/api/users/{id}/orders/{id}"
        assert (
            canonicalize_path("/api/items/550e8400-e29b-41d4-a716-446655440000/")
            == "/api/items/{id}"
        )
        assert canonicalize_path("", "http://localhost:3000/rest/products/12/reviews?page=2") == (
            "/rest/products/{id}/reviews"
        )
        assert canonicalize_path("/") == "/"

    def test_severity_normalization_and_cvss_fallback(self):
        assert normalize_severity("crit") == "CRITICAL"
        assert normalize_severity("ERROR") == "HIGH"
        assert normalize_severity("warning") == "MEDIUM"
        assert normalize_severity("note") == "LOW"
        assert normalize_severity("unknown") == "INFO"

        payload = json.dumps(
            [
                {"template-id": "r1", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/a", "info": {"name": "Crit", "severity": "critical"}},
                {"template-id": "r2", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/b", "info": {"name": "High", "severity": "high"}},
                {"template-id": "r3", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/c", "info": {"name": "Med", "severity": "medium"}},
                {"template-id": "r4", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/d", "info": {"name": "Low", "severity": "low"}},
                {"template-id": "r5", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/e", "info": {"name": "Info", "severity": "info"}},
                {"template-id": "r6", "host": "http://localhost:3000", "matched-at": "http://localhost:3000/f", "info": {"name": "Explicit", "severity": "medium", "classification": {"cvss-score": 6.4}}},
            ]
        ).encode("utf-8")

        findings = normalize_scan("nuclei", payload)
        scores_by_title = {f.title: f.cvss_score for f in findings}
        assert scores_by_title["Crit"] == 9.5
        assert scores_by_title["High"] == 7.5
        assert scores_by_title["Med"] == 5.0
        assert scores_by_title["Low"] == 2.5
        assert scores_by_title["Info"] == 0.0
        assert scores_by_title["Explicit"] == 6.4


class TestParsersAndFaultTolerance:
    @pytest.mark.parametrize(
        ("tool", "filename"),
        [
            ("zap", "zap_report.json"),
            ("nuclei", "nuclei_report.json"),
            ("trivy", "trivy_report.json"),
            ("sarif", "semgrep_report.sarif"),
        ],
    )
    def test_sample_scans_parse_cleanly(self, tool: str, filename: str):
        raw_bytes = (SAMPLE_SCANS_DIR / filename).read_bytes()
        findings = normalize_scan(tool, raw_bytes)
        assert len(findings) > 0
        assert all(f.source_tool == tool for f in findings)
        assert all(f.host for f in findings)
        assert all(f.normalized_path.startswith("/") for f in findings)

    def test_host_override_applies_to_all_findings(self):
        raw_bytes = (SAMPLE_SCANS_DIR / "semgrep_report.sarif").read_bytes()
        findings = normalize_scan("sarif", raw_bytes, host_override="host.docker.internal:3000")
        assert len(findings) > 0
        assert all(f.host == "localhost:3000" for f in findings)

    def test_nuclei_jsonl_supported(self):
        line1 = json.dumps(
            {
                "template-id": "cve-2021-44228",
                "host": "http://127.0.0.1:3000",
                "matched-at": "http://127.0.0.1:3000/api/login",
                "info": {
                    "name": "Log4j RCE",
                    "severity": "critical",
                    "classification": {"cve-id": ["CVE-2021-44228"]},
                },
            }
        )
        line2 = json.dumps(
            {
                "template-id": "xss-reflected",
                "host": "http://127.0.0.1:3000",
                "matched-at": "http://127.0.0.1:3000/search?q=test",
                "info": {"name": "Reflected XSS", "severity": "medium"},
            }
        )
        jsonl_bytes = f"{line1}\n{line2}\n".encode("utf-8")
        findings = normalize_scan("nuclei", jsonl_bytes)
        assert len(findings) == 2
        assert findings[0].cve_id == "CVE-2021-44228"
        assert findings[0].host == "localhost:3000"
        assert findings[1].normalized_path == "/search"

    def test_malformed_entries_skipped_without_crashing(self):
        # Mix valid Nuclei entries with malformed non-dict / broken items
        payload = json.dumps(
            [
                "not-a-dict",
                {"info": "invalid-info-type"},
                {
                    "template-id": "valid-rule",
                    "host": "http://localhost:3000",
                    "matched-at": "http://localhost:3000/api/health",
                    "info": {"name": "Valid Finding", "severity": "low"},
                },
            ]
        ).encode("utf-8")
        findings = normalize_scan("nuclei", payload)
        assert len(findings) == 1
        assert findings[0].title == "Valid Finding"

    def test_unsupported_tool_and_invalid_json_raise_value_error(self):
        with pytest.raises(ValueError, match="Unsupported scanner tool"):
            normalize_scan("burp", b"{}")

        with pytest.raises(ValueError):
            normalize_scan("zap", b"{not valid json")
