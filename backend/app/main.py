"""FastAPI app & CORS setup."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.config import settings
from app.db import close_db, connect_db
from app.routes import assets, ingest, metrics, vulnerabilities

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


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Manage MongoDB lifecycle and default asset seeding."""
    db = await connect_db()
    await seed_default_assets(db)
    yield
    await close_db()


app = FastAPI(
    title="Risk Prioritization & Deduplication Engine",
    version="0.1.0",
    description="Phase 1 Core MVP API for multi-scanner ingestion, deduplication, and risk scoring.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router)
app.include_router(vulnerabilities.router)
app.include_router(assets.router)
app.include_router(metrics.router)


@app.get("/api/health", tags=["health"])
async def health_check() -> dict[str, str]:
    """Basic readiness check."""
    return {"status": "ok"}
