"""Dashboard KPI aggregations and labeled dataset evaluation from MongoDB collections."""

import json
import logging

from motor.motor_asyncio import AsyncIOMotorDatabase
from rapidfuzz import fuzz

from app.config import REPO_ROOT, settings
from app.models.scan_run import EvaluationMetricsResponse, MetricsResponse

logger = logging.getLogger(__name__)

_DEFAULT_BUCKETS: dict[str, int] = {
    "Confirmed": 0,
    "Needs Review": 0,
    "Likely False Positive": 0,
}

_DEFAULT_SSVC: dict[str, int] = {
    "Act": 0,
    "Attend": 0,
    "Track*": 0,
    "Track": 0,
}


async def compute_metrics(db: AsyncIOMotorDatabase) -> MetricsResponse:
    """Aggregate raw alert count, unique count, noise reduction %, bucket & SSVC counts."""
    raw_agg = await db["scan_runs"].aggregate(
        [{"$group": {"_id": None, "total_raw": {"$sum": "$raw_alert_count"}}}]
    ).to_list(length=1)
    total_raw_alerts = int(raw_agg[0]["total_raw"]) if raw_agg else 0

    total_unique = int(await db["vulnerabilities"].count_documents({}))

    if total_raw_alerts > 0:
        reduction = ((total_raw_alerts - total_unique) / total_raw_alerts) * 100.0
        noise_reduction_pct = round(max(0.0, reduction), 2)
    else:
        noise_reduction_pct = 0.0

    bucket_counts = dict(_DEFAULT_BUCKETS)
    bucket_agg = await db["vulnerabilities"].aggregate(
        [{"$group": {"_id": "$confidence_bucket", "count": {"$sum": 1}}}]
    ).to_list(length=10)
    for row in bucket_agg:
        bucket_name = row.get("_id")
        if isinstance(bucket_name, str):
            bucket_counts[bucket_name] = int(row.get("count", 0))

    ssvc_counts = dict(_DEFAULT_SSVC)
    ssvc_agg = await db["vulnerabilities"].aggregate(
        [{"$group": {"_id": "$ssvc_decision", "count": {"$sum": 1}}}]
    ).to_list(length=10)
    for row in ssvc_agg:
        decision = row.get("_id")
        key = decision if isinstance(decision, str) and decision in ssvc_counts else "Track"
        ssvc_counts[key] = ssvc_counts.get(key, 0) + int(row.get("count", 0))

    return MetricsResponse(
        total_raw_alerts=total_raw_alerts,
        total_unique=total_unique,
        noise_reduction_pct=noise_reduction_pct,
        bucket_counts=bucket_counts,
        ssvc_counts=ssvc_counts,
    )


def _match_labeled_item(item: dict, vulns: list[dict]) -> dict | None:
    """Find the corresponding vulnerability document in DB for a labeled evaluation item."""
    host = str(item.get("host", "")).strip().lower()
    path = str(item.get("normalized_path", "")).strip()
    cve_id = (item.get("cve_id") or "").strip().upper()
    cwe_id = (item.get("cwe_id") or "").strip().upper()
    title = str(item.get("title", "")).strip()

    candidates = [
        v for v in vulns
        if str(v.get("host", "")).strip().lower() == host
        and str(v.get("normalized_path", "")).strip() == path
    ]
    if not candidates:
        return None

    if cve_id:
        for v in candidates:
            if (v.get("cve_id") or "").strip().upper() == cve_id:
                return v

    best_match: dict | None = None
    best_score = -1.0
    for v in candidates:
        score = float(fuzz.token_set_ratio(title, str(v.get("title", ""))))
        if score >= settings.fuzzy_match_threshold and score > best_score:
            best_score = score
            best_match = v
    if best_match is not None:
        return best_match

    if cwe_id:
        for v in candidates:
            if (v.get("cwe_id") or "").strip().upper() == cwe_id:
                return v

    return None


async def evaluate_against_labeled_dataset(
    db: AsyncIOMotorDatabase,
) -> EvaluationMetricsResponse:
    """Evaluate persisted vulnerabilities against sample_scans/labeled_eval_dataset.json."""
    dataset_path = REPO_ROOT / "sample_scans" / "labeled_eval_dataset.json"
    if not dataset_path.exists():
        logger.warning("Labeled evaluation dataset not found at %s", dataset_path)
        return EvaluationMetricsResponse(
            total_labeled=0,
            true_positives=0,
            false_positives=0,
            false_negatives=0,
            true_negatives=0,
            recall_pct=0.0,
            fp_reduction_pct=0.0,
            precision_pct=0.0,
        )

    payload = json.loads(dataset_path.read_text(encoding="utf-8"))
    items = payload.get("items", []) if isinstance(payload, dict) else []

    vulns = await db["vulnerabilities"].find({}).to_list(length=5000)

    true_positives = 0
    false_positives = 0
    false_negatives = 0
    true_negatives = 0

    for item in items:
        label = str(item.get("label", "")).strip().upper()
        matched = _match_labeled_item(item, vulns)

        is_predicted_positive = (
            matched is not None
            and matched.get("confidence_bucket") in {"Confirmed", "Needs Review"}
            and matched.get("status") != "False Positive"
        )

        if label == "TP":
            if is_predicted_positive:
                true_positives += 1
            else:
                false_negatives += 1
        elif label == "FP":
            if is_predicted_positive:
                false_positives += 1
            else:
                true_negatives += 1

    total_labeled = len(items)
    tp_total = true_positives + false_negatives
    fp_total = true_negatives + false_positives
    pred_pos = true_positives + false_positives

    recall_pct = round((true_positives / tp_total) * 100.0, 2) if tp_total > 0 else 0.0
    fp_reduction_pct = round((true_negatives / fp_total) * 100.0, 2) if fp_total > 0 else 0.0
    precision_pct = round((true_positives / pred_pos) * 100.0, 2) if pred_pos > 0 else 0.0

    return EvaluationMetricsResponse(
        total_labeled=total_labeled,
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        true_negatives=true_negatives,
        recall_pct=recall_pct,
        fp_reduction_pct=fp_reduction_pct,
        precision_pct=precision_pct,
    )
