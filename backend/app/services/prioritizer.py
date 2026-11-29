"""Context-aware 0-100 risk prioritization scoring."""

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import settings
from app.models.asset import AssetCriticality, AssetExposure
from app.models.vulnerability import ScoreBreakdown, SeverityLevel, SSVCDecision

DEFAULT_ASSET_CRITICALITY_SCORE = 40.0

_SSVC_SLA_DAYS: dict[SSVCDecision, int] = {
    "Act": 3,
    "Attend": 14,
    "Track*": 30,
    "Track": 60,
}

_ASSET_CRITICALITY_MATRIX: dict[tuple[AssetExposure, AssetCriticality], float] = {
    ("public", "critical"): 100.0,
    ("public", "high"): 70.0,
    ("public", "medium"): 70.0,
    ("public", "low"): 40.0,
    ("internal", "critical"): 40.0,
    ("internal", "high"): 40.0,
    ("internal", "medium"): 15.0,
    ("internal", "low"): 15.0,
}


def get_asset_criticality_score(
    exposure: AssetExposure | None,
    criticality: AssetCriticality | None,
) -> float:
    """Return 0-100 asset criticality score from exposure/criticality matrix."""
    if exposure is None or criticality is None:
        return DEFAULT_ASSET_CRITICALITY_SCORE
    return _ASSET_CRITICALITY_MATRIX.get(
        (exposure, criticality),
        DEFAULT_ASSET_CRITICALITY_SCORE,
    )


def compute_risk_breakdown(
    cvss_score: float,
    epss_score: float,
    in_cisa_kev: bool,
    asset_criticality_score: float = DEFAULT_ASSET_CRITICALITY_SCORE,
) -> tuple[float, ScoreBreakdown]:
    """Compute weighted 0-100 risk score and component-level ScoreBreakdown."""
    cvss_norm = (max(0.0, min(10.0, cvss_score)) / 10.0) * 100.0
    epss_norm = max(0.0, min(1.0, epss_score)) * 100.0
    kev_boost = 100.0 if in_cisa_kev else 0.0
    asset_score = max(0.0, min(100.0, asset_criticality_score))

    cvss_contrib = settings.weight_cvss * cvss_norm
    epss_contrib = settings.weight_epss * epss_norm
    kev_contrib = settings.weight_kev * kev_boost
    asset_contrib = settings.weight_asset * asset_score

    raw = cvss_contrib + epss_contrib + kev_contrib + asset_contrib
    total = round(max(0.0, min(100.0, raw)), 2)
    breakdown = ScoreBreakdown(
        cvss_contribution=round(cvss_contrib, 2),
        epss_contribution=round(epss_contrib, 2),
        kev_contribution=round(kev_contrib, 2),
        asset_contribution=round(asset_contrib, 2),
        asset_criticality_score=round(asset_score, 2),
    )
    return total, breakdown


def compute_risk_score(
    cvss_score: float,
    epss_score: float,
    in_cisa_kev: bool,
    asset_criticality_score: float = DEFAULT_ASSET_CRITICALITY_SCORE,
) -> float:
    """Compute weighted 0-100 risk score from CVSS, EPSS, KEV, and asset criticality."""
    total, _ = compute_risk_breakdown(
        cvss_score=cvss_score,
        epss_score=epss_score,
        in_cisa_kev=in_cisa_kev,
        asset_criticality_score=asset_criticality_score,
    )
    return total


def compute_ssvc(
    in_cisa_kev: bool,
    epss_score: float,
    severity: SeverityLevel,
    exposure: AssetExposure | None = None,
) -> tuple[SSVCDecision, int]:
    """Determine SSVC decision and SLA days (Act=3d, Attend=14d, Track*=30d, Track=60d)."""
    if in_cisa_kev or (
        epss_score >= settings.kev_epss_override_threshold
        and (exposure == "public" or severity in {"CRITICAL", "HIGH"})
    ):
        decision: SSVCDecision = "Act"
    elif epss_score >= 0.20 or (
        severity in {"CRITICAL", "HIGH"} and exposure == "public"
    ):
        decision = "Attend"
    elif (
        severity in {"CRITICAL", "HIGH", "MEDIUM"}
        or exposure == "public"
        or epss_score >= 0.05
    ):
        decision = "Track*"
    else:
        decision = "Track"

    return decision, _SSVC_SLA_DAYS[decision]


async def load_asset_context_map(
    db: AsyncIOMotorDatabase,
) -> dict[str, tuple[float, AssetExposure | None]]:
    """Load registered assets and map host -> (criticality_score, exposure)."""
    context_map: dict[str, tuple[float, AssetExposure | None]] = {}
    cursor = db["assets"].find({}, {"host": 1, "exposure": 1, "criticality": 1})
    async for doc in cursor:
        host = doc.get("host")
        if isinstance(host, str) and host.strip():
            exposure = doc.get("exposure")
            score = get_asset_criticality_score(exposure, doc.get("criticality"))
            context_map[host.strip().lower()] = (score, exposure)
    return context_map


async def load_asset_criticality_map(db: AsyncIOMotorDatabase) -> dict[str, float]:
    """Load registered assets from MongoDB and map host -> criticality score."""
    context_map = await load_asset_context_map(db)
    return {host: score for host, (score, _) in context_map.items()}
