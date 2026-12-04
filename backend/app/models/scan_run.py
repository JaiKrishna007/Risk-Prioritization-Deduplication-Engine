"""Scan ingestion audit log & metrics schemas (Frozen Checkpoint 1 Contract)."""

from typing import Literal

from pydantic import BaseModel, Field

from app.models.vulnerability import UTCDatetime

ScanStatus = Literal["success", "failed"]


class ScanRunInDB(BaseModel):
    """Schema persisted in MongoDB `scan_runs` collection."""

    scan_id: str
    source_tool: str
    ingested_at: UTCDatetime
    raw_alert_count: int = 0
    new_unique_count: int = 0
    merged_duplicate_count: int = 0
    suppressed_count: int = 0
    status: ScanStatus = "success"
    target_host: str | None = None
    filename: str | None = None
    target_hosts: list[str] = Field(default_factory=list)


class IngestResponse(BaseModel):
    """Response schema for POST /api/ingest."""

    scan_id: str
    raw_alert_count: int
    new_unique_count: int
    merged_duplicate_count: int
    suppressed_count: int
    health_warning: str | None = None


class MetricsResponse(BaseModel):
    """Response schema for GET /api/metrics."""

    total_raw_alerts: int
    total_unique: int
    noise_reduction_pct: float
    bucket_counts: dict[str, int]
    ssvc_counts: dict[str, int] = Field(default_factory=dict)


class RescoreResponse(BaseModel):
    """Response schema for POST /api/rescore."""

    rescored_count: int
    updated_at: UTCDatetime


class EvaluationMetricsResponse(BaseModel):
    """Response schema for GET /api/metrics/evaluation."""

    total_labeled: int
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    recall_pct: float
    fp_reduction_pct: float
    precision_pct: float
