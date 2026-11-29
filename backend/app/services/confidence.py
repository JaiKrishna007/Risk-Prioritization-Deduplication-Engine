"""High-recall confidence scoring and bucket assignment."""

from app.config import settings
from app.models.vulnerability import ConfidenceBucket, SeverityLevel


def assign_confidence_bucket(score: int) -> ConfidenceBucket:
    """Map a 0-100 confidence score to its triage bucket."""
    if score >= 75:
        return "Confirmed"
    if score >= 40:
        return "Needs Review"
    return "Likely False Positive"


def compute_confidence(
    sources: list[str],
    evidence: list[str],
    severity: SeverityLevel,
    low_confidence_flag: bool = False,
    in_cisa_kev: bool = False,
    epss_score: float = 0.0,
    active_verification_delta: int = 0,
) -> tuple[int, ConfidenceBucket]:
    """Compute confidence score (0-100) and bucket with KEV/EPSS safety override."""
    score = 40

    if len(sources) >= 2:
        score += 35

    has_evidence = any(bool(item and item.strip()) for item in evidence)
    if has_evidence:
        score += 15
    elif severity in {"INFO", "LOW"}:
        score -= 15

    if low_confidence_flag:
        score -= 15

    score += active_verification_delta

    # Safety override applied LAST so critical real threats are never buried.
    if in_cisa_kev or epss_score >= settings.kev_epss_override_threshold:
        score = max(score, 75)

    clamped = max(0, min(100, score))
    return clamped, assign_confidence_bucket(clamped)
