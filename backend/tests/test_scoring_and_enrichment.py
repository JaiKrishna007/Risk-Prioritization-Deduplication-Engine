"""Tests for confidence bucketing, KEV/EPSS guardrail, risk scoring, and offline fallback."""

from __future__ import annotations

import pytest

from app.services.confidence import compute_confidence
from app.services.enrichment import clear_kev_cache, enrich_cves
from app.services.prioritizer import (
    DEFAULT_ASSET_CRITICALITY_SCORE,
    compute_risk_score,
    get_asset_criticality_score,
)


class TestConfidenceScoring:
    def test_baseline_and_penalties_reach_likely_false_positive(self):
        # Baseline 40 -> Needs Review
        score, bucket = compute_confidence(
            sources=["zap"], evidence=[], severity="MEDIUM", low_confidence_flag=False
        )
        assert score == 40
        assert bucket == "Needs Review"

        # Empty evidence + INFO/LOW -> 40 - 15 = 25 (Likely False Positive)
        score, bucket = compute_confidence(
            sources=["zap"], evidence=[], severity="LOW", low_confidence_flag=False
        )
        assert score == 25
        assert bucket == "Likely False Positive"

        # Low confidence flag only -> 40 - 15 = 25 (Likely False Positive)
        score, bucket = compute_confidence(
            sources=["zap"], evidence=["header"], severity="HIGH", low_confidence_flag=True
        )
        # 40 + 15 (evidence) - 15 (low_confidence) = 40
        assert score == 40
        assert bucket == "Needs Review"

        # Empty evidence + INFO + low_confidence_flag -> 40 - 15 - 15 = 10
        score, bucket = compute_confidence(
            sources=["zap"], evidence=[], severity="INFO", low_confidence_flag=True
        )
        assert score == 10
        assert bucket == "Likely False Positive"

    def test_multi_tool_corroboration_boosts_to_confirmed(self):
        score, bucket = compute_confidence(
            sources=["zap", "nuclei"],
            evidence=[],
            severity="MEDIUM",
            low_confidence_flag=False,
        )
        assert score == 75
        assert bucket == "Confirmed"

        score_with_ev, bucket_with_ev = compute_confidence(
            sources=["zap", "nuclei"],
            evidence=["GET /api/users/1 500"],
            severity="HIGH",
            low_confidence_flag=False,
        )
        assert score_with_ev == 90
        assert bucket_with_ev == "Confirmed"

    def test_kev_and_epss_safety_override_applied_last(self):
        # Even with maximum penalties (score = 10), KEV forces >= 75 (Confirmed)
        score_kev, bucket_kev = compute_confidence(
            sources=["zap"],
            evidence=[],
            severity="INFO",
            low_confidence_flag=True,
            in_cisa_kev=True,
            epss_score=0.0,
        )
        assert score_kev == 75
        assert bucket_kev == "Confirmed"

        # EPSS >= 0.50 forces >= 75 (Confirmed)
        score_epss, bucket_epss = compute_confidence(
            sources=["zap"],
            evidence=[],
            severity="LOW",
            low_confidence_flag=True,
            in_cisa_kev=False,
            epss_score=0.50,
        )
        assert score_epss == 75
        assert bucket_epss == "Confirmed"

        # EPSS = 0.49 does NOT trigger override
        score_below, bucket_below = compute_confidence(
            sources=["zap"],
            evidence=[],
            severity="LOW",
            low_confidence_flag=True,
            in_cisa_kev=False,
            epss_score=0.49,
        )
        assert score_below == 10
        assert bucket_below == "Likely False Positive"


class TestRiskPrioritization:
    @pytest.mark.parametrize(
        ("exposure", "criticality", "expected_asset_score"),
        [
            ("public", "critical", 100.0),
            ("public", "high", 70.0),
            ("public", "medium", 70.0),
            ("public", "low", 40.0),
            ("internal", "critical", 40.0),
            ("internal", "high", 40.0),
            ("internal", "medium", 15.0),
            ("internal", "low", 15.0),
            (None, None, DEFAULT_ASSET_CRITICALITY_SCORE),
        ],
    )
    def test_risk_score_across_all_asset_criticalities(
        self, exposure, criticality, expected_asset_score
    ):
        asset_score = get_asset_criticality_score(exposure, criticality)
        assert asset_score == expected_asset_score

        cvss = 9.0
        epss = 0.80
        in_kev = True
        expected = round(
            (0.35 * 90.0) + (0.30 * 80.0) + (0.20 * 100.0) + (0.15 * expected_asset_score),
            2,
        )
        assert compute_risk_score(cvss, epss, in_kev, asset_score) == expected

    def test_risk_score_bounds(self):
        assert compute_risk_score(10.0, 1.0, True, 100.0) == 100.0
        assert compute_risk_score(0.0, 0.0, False, 0.0) == 0.0


class TestOfflineEnrichmentFallback:
    @pytest.mark.asyncio
    async def test_network_timeout_falls_back_to_local_snapshots(
        self, mock_offline_enrichment
    ):
        clear_kev_cache()
        intel_map = await enrich_cves(["CVE-2021-44228", "CVE-2023-38545", "CVE-9999-0000"])

        log4j = intel_map["CVE-2021-44228"]
        assert log4j.in_cisa_kev is True
        assert log4j.epss_score == pytest.approx(0.97565, rel=1e-4)

        curl_cve = intel_map["CVE-2023-38545"]
        assert curl_cve.in_cisa_kev is False
        assert curl_cve.epss_score == pytest.approx(0.042, rel=1e-4)

        unknown = intel_map["CVE-9999-0000"]
        assert unknown.in_cisa_kev is False
        assert unknown.epss_score == 0.0
