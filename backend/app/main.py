"""FastAPI app, CORS setup, and Phase 4 continuous rescoring scheduler."""

from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from typing import AsyncIterator

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import settings
from app.db import close_db, connect_db, get_db
from app.routes import assets, ingest, metrics, vulnerabilities
from app.services.rescorer import rescore_all_vulnerabilities

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

DEFAULT_DEMO_ASSETS = [
    {
        "host": "localhost:3000",
        "name": "OWASP Juice Shop (Local Public Demo)",
        "exposure": "public",
        "criticality": "critical",
    },
    {
        "host": "payment-api",
        "name": "Payment Processing API (CI/CD Target)",
        "exposure": "public",
        "criticality": "critical",
    },
    {
        "host": "intern-test-vm",
        "name": "Internal QA / Intern Test VM",
        "exposure": "internal",
        "criticality": "low",
    },
]


async def seed_default_assets(db: AsyncIOMotorDatabase) -> None:
    """Register default demo assets only if the assets collection is empty."""
    count = await db["assets"].count_documents({})
    if count == 0:
        await db["assets"].insert_many(DEFAULT_DEMO_ASSETS)
        logger.info("Seeded %d default demo assets.", len(DEFAULT_DEMO_ASSETS))


async def _scheduled_rescore_job() -> None:
    """Periodic background rescoring job against fresh EPSS/KEV & asset context."""
    try:
        db = get_db()
        count = await rescore_all_vulnerabilities(db, trigger_reason="scheduled_rescore")
        logger.info("Scheduled rescore completed (%d vulnerabilities evaluated).", count)
    except Exception as exc:
        logger.warning("Scheduled rescore job failed: %s", exc)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Manage MongoDB lifecycle, asset seeding, and APScheduler background rescoring."""
    db = await connect_db()
    await seed_default_assets(db)

    scheduler: AsyncIOScheduler | None = None
    running_pytest = "pytest" in sys.modules
    if settings.enable_scheduler and not running_pytest:
        scheduler = AsyncIOScheduler(
            job_defaults={"max_instances": 1, "coalesce": True}
        )
        scheduler.add_job(
            _scheduled_rescore_job,
            trigger="interval",
            minutes=max(1, settings.rescore_interval_minutes),
            id="continuous_rescore",
            replace_existing=True,
        )
        scheduler.start()
        logger.info(
            "APScheduler continuous rescoring started (interval=%d min, max_instances=1, coalesce=True).",
            max(1, settings.rescore_interval_minutes),
        )

    try:
        yield
    finally:
        if scheduler is not None and scheduler.running:
            scheduler.shutdown(wait=False)
        await close_db()


app = FastAPI(
    title="Risk Prioritization & Deduplication Engine",
    version="0.4.0",
    description="Phase 1-4 API for multi-scanner ingestion, deduplication, BOD 26-04 SSVC, OpenVEX, and remediation.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Total-Count"],
)

app.include_router(ingest.router)
app.include_router(vulnerabilities.router)
app.include_router(assets.router)
app.include_router(metrics.router)


@app.get("/api/health", tags=["health"])
async def health_check() -> dict[str, str]:
    """Basic readiness check."""
    return {"status": "ok"}


@app.get("/healthz", tags=["health"])
async def healthz() -> dict[str, str]:
    """Liveness probe indicating the FastAPI process is alive."""
    return {"status": "alive"}


@app.get("/readyz", tags=["health"])
async def readyz() -> dict[str, str]:
    """Readiness probe verifying MongoDB connectivity."""
    try:
        db = get_db()
        await db.command("ping")
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"MongoDB not ready: {exc}") from exc
    return {"status": "ready"}
