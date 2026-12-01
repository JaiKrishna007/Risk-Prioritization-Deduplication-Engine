"""Dashboard KPI metrics, evaluation, and rescoring endpoints."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.db import get_db
from app.models.scan_run import (
    EvaluationMetricsResponse,
    MetricsResponse,
    RescoreResponse,
)
from app.services.metrics import compute_metrics, evaluate_against_labeled_dataset
from app.services.rescorer import rescore_all_vulnerabilities

router = APIRouter(prefix="/api", tags=["metrics"])


@router.get("/metrics", response_model=MetricsResponse)
async def get_metrics() -> MetricsResponse:
    """Return aggregated ingestion and deduplication KPIs."""
    db = get_db()
    return await compute_metrics(db)


@router.get("/metrics/evaluation", response_model=EvaluationMetricsResponse)
async def get_evaluation_metrics() -> EvaluationMetricsResponse:
    """Evaluate current vulnerabilities against the labeled ground-truth dataset."""
    db = get_db()
    return await evaluate_against_labeled_dataset(db)


@router.post("/rescore", response_model=RescoreResponse)
async def trigger_rescore() -> RescoreResponse:
    """Recalculate risk scores, SSVC decisions, and expired suppressions for all findings."""
    db = get_db()
    count = await rescore_all_vulnerabilities(db)
    return RescoreResponse(
        rescored_count=count,
        updated_at=datetime.now(timezone.utc),
    )
