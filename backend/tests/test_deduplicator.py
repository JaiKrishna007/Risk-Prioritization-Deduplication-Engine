"""Tests for Tier-1/Tier-2 deduplication, merge preservation, and triage status rules."""

from __future__ import annotations

import pytest

from app.models.vulnerability import NormalizedFinding
from app.services.deduplicator import compute_fingerprint, process_findings
from app.services.enrichment import ThreatIntel


def _make_finding(**overrides) -> NormalizedFinding:
    defaults = {
        "source_tool": "zap",
        "host": "localhost:3000",
        "normalized_path": "/rest/user/login",
        "raw_endpoint": "http://localhost:3000/rest/user/login",
        "cve_id": None,
        "cwe_id": "CWE-89",
        "rule_id": "zap-40018",
        "title": "SQL Injection",
        "description": "SQL injection in login endpoint",
        "severity": "HIGH",
        "cvss_score": 8.6,
        "evidence": ["email=' OR 1=1--"],
        "low_confidence": False,
    }
    defaults.update(overrides)
    return NormalizedFinding(**defaults)


class TestFingerprintingAndTier1:
    def test_fingerprint_priority_cve_over_cwe_over_rule_over_title(self):
        fp_cve = compute_fingerprint("localhost:3000", "/api/users/{id}", cve_id="CVE-2021-44228", cwe_id="CWE-502", rule_id="r1", title="T1")
        fp_cve_same = compute_fingerprint("localhost:3000", "/api/users/{id}", cve_id="CVE-2021-44228", cwe_id="CWE-999", rule_id="r2", title="T2")
        assert fp_cve == fp_cve_same

        fp_cwe = compute_fingerprint("localhost:3000", "/api/users/{id}", cwe_id="CWE-89", rule_id="r1", title="T1")
        fp_cwe_same = compute_fingerprint("localhost:3000", "/api/users/{id}", cwe_id="CWE-89", rule_id="r2", title="T2")
        assert fp_cwe == fp_cwe_same

        fp_rule = compute_fingerprint("localhost:3000", "/api/users/{id}", rule_id="semgrep-sqli", title="T1")
        fp_rule_same = compute_fingerprint("localhost:3000", "/api/users/{id}", rule_id="semgrep-sqli", title="T2")
        assert fp_rule == fp_rule_same

    @pytest.mark.asyncio
    async def test_tier1_exact_fingerprint_merges_and_preserves_sources_and_evidence(self, test_db):
        f1 = _make_finding(
            source_tool="zap",
            cve_id="CVE-2023-1001",
            evidence=["payload-1", "shared-evidence"],
        )
        f2 = _make_finding(
            source_tool="nuclei",
            cve_id="CVE-2023-1001",
            evidence=["shared-evidence", "payload-2"],
        )

        res1 = await process_findings(test_db, [f1], {})
        res2 = await process_findings(test_db, [f2], {})

        assert res1.new_unique_count == 1
        assert res2.merged_duplicate_count == 1
        assert res2.new_unique_count == 0

        docs = await test_db["vulnerabilities"].find({}).to_list(length=10)
        assert len(docs) == 1
        doc = docs[0]
        assert doc["sources"] == ["zap", "nuclei"]
        assert doc["evidence"] == ["payload-1", "shared-evidence", "payload-2"]
        assert doc["occurrence_count"] == 2
        assert doc["confidence_bucket"] == "Confirmed"
        assert doc["confidence_score"] >= 75


class TestTier2FuzzyDeduplication:
    @pytest.mark.asyncio
    async def test_tier2_fuzzy_merge_similar_titles_same_host_and_path(self, test_db):
        # Different rule_ids and no shared CVE/CWE -> Tier-1 misses, Tier-2 RapidFuzz >= 85 hits
        f1 = _make_finding(
            source_tool="zap",
            cve_id=None,
            cwe_id=None,
            rule_id="zap-sqli-1",
            title="SQL Injection in Login Endpoint",
            evidence=["zap-snippet"],
        )
        f2 = _make_finding(
            source_tool="sarif",
            cve_id=None,
            cwe_id=None,
            rule_id="semgrep.js.sqli",
            title="SQL Injection in Login Endpoint (Semgrep)",
            evidence=["semgrep-snippet"],
        )

        await process_findings(test_db, [f1], {})
        res2 = await process_findings(test_db, [f2], {})

        assert res2.merged_duplicate_count == 1
        docs = await test_db["vulnerabilities"].find({}).to_list(length=10)
        assert len(docs) == 1
        assert docs[0]["sources"] == ["zap", "sarif"]
        assert docs[0]["evidence"] == ["zap-snippet", "semgrep-snippet"]
        assert docs[0]["occurrence_count"] == 2

    @pytest.mark.asyncio
    async def test_tier2_does_not_merge_dissimilar_titles(self, test_db):
        f1 = _make_finding(
            source_tool="zap",
            cve_id=None,
            cwe_id=None,
            rule_id="zap-1",
            title="Cross-Site Scripting (Reflected)",
        )
        f2 = _make_finding(
            source_tool="nuclei",
            cve_id=None,
            cwe_id=None,
            rule_id="nuclei-2",
            title="Missing Strict-Transport-Security Header",
        )

        await process_findings(test_db, [f1, f2], {})
        docs = await test_db["vulnerabilities"].find({}).to_list(length=10)
        assert len(docs) == 2


class TestReingestionStatusAndPersistenceInvariants:
    @pytest.mark.asyncio
    async def test_false_positive_suppresses_without_override(self, test_db):
        finding = _make_finding(cve_id="CVE-2023-38545", evidence=["banner"])
        await process_findings(test_db, [finding], {})

        await test_db["vulnerabilities"].update_one(
            {}, {"$set": {"status": "False Positive"}}
        )

        # Re-ingest with low EPSS and not in KEV -> suppressed
        res = await process_findings(
            test_db,
            [_make_finding(source_tool="nuclei", cve_id="CVE-2023-38545", evidence=["new-ev"])],
            {"CVE-2023-38545": ThreatIntel(epss_score=0.04, in_cisa_kev=False)},
        )
        assert res.suppressed_count == 1
        assert res.merged_duplicate_count == 0

        doc = await test_db["vulnerabilities"].find_one({})
        assert doc["status"] == "False Positive"
        assert doc["occurrence_count"] == 1
        assert doc["sources"] == ["zap"]

    @pytest.mark.asyncio
    async def test_false_positive_reopens_to_open_when_kev_or_high_epss_triggers(self, test_db):
        finding = _make_finding(cve_id="CVE-2021-44228")
        await process_findings(test_db, [finding], {})
        await test_db["vulnerabilities"].update_one(
            {}, {"$set": {"status": "False Positive"}}
        )

        res = await process_findings(
            test_db,
            [_make_finding(source_tool="nuclei", cve_id="CVE-2021-44228", evidence=["jndi-hit"])],
            {"CVE-2021-44228": ThreatIntel(epss_score=0.97, in_cisa_kev=True)},
        )
        assert res.suppressed_count == 0
        assert res.merged_duplicate_count == 1

        doc = await test_db["vulnerabilities"].find_one({})
        assert doc["status"] == "Open"
        assert doc["sources"] == ["zap", "nuclei"]
        assert doc["occurrence_count"] == 2
        assert doc["confidence_bucket"] == "Confirmed"
        assert doc["confidence_score"] >= 75

    @pytest.mark.asyncio
    async def test_fixed_finding_reopens_to_open_on_regression(self, test_db):
        finding = _make_finding(cve_id="CVE-2022-22965", evidence=["old-proof"])
        await process_findings(test_db, [finding], {})
        await test_db["vulnerabilities"].update_one({}, {"$set": {"status": "Fixed"}})

        res = await process_findings(
            test_db,
            [_make_finding(source_tool="nuclei", cve_id="CVE-2022-22965", evidence=["regression-proof"])],
            {},
        )
        assert res.merged_duplicate_count == 1
        doc = await test_db["vulnerabilities"].find_one({})
        assert doc["status"] == "Open"
        assert doc["occurrence_count"] == 2
        assert "regression-proof" in doc["evidence"]

    @pytest.mark.asyncio
    async def test_low_confidence_alerts_are_never_deleted(self, test_db):
        low_conf = _make_finding(
            source_tool="zap",
            severity="INFO",
            cvss_score=0.0,
            evidence=[],
            low_confidence=True,
            title="Informational Header",
        )
        res = await process_findings(test_db, [low_conf], {})
        assert res.new_unique_count == 1
        doc = await test_db["vulnerabilities"].find_one({})
        assert doc is not None
        assert doc["confidence_bucket"] == "Likely False Positive"
        assert doc["confidence_score"] == 10
