"""Motor MongoDB connection & indexes."""

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from app.config import settings

_client: AsyncIOMotorClient | None = None
_db: AsyncIOMotorDatabase | None = None


async def connect_db() -> AsyncIOMotorDatabase:
    """Initialize Motor client, ensure indexes, and return database handle."""
    global _client, _db
    if _client is None:
        _client = AsyncIOMotorClient(settings.mongodb_uri)
        _db = _client[settings.database_name]
        await ensure_indexes(_db)
    return _db


async def close_db() -> None:
    """Close Motor client on shutdown."""
    global _client, _db
    if _client is not None:
        _client.close()
        _client = None
        _db = None


def get_db() -> AsyncIOMotorDatabase:
    """Return active database handle; raises if not connected."""
    if _db is None:
        raise RuntimeError("Database is not initialized. Call connect_db() first.")
    return _db


def set_db_for_testing(db: AsyncIOMotorDatabase | None) -> None:
    """Override database handle for isolated test suites."""
    global _db
    _db = db


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    """Create required MongoDB indexes idempotently."""
    vulns = db["vulnerabilities"]
    await vulns.create_index([("fingerprint", ASCENDING)], unique=True)
    await vulns.create_index([("host", ASCENDING)])
    await vulns.create_index([("normalized_path", ASCENDING)])
    await vulns.create_index([("confidence_bucket", ASCENDING)])
    await vulns.create_index([("status", ASCENDING)])
    await vulns.create_index([("risk_score", DESCENDING)])
    await vulns.create_index([("host", ASCENDING), ("normalized_path", ASCENDING)])
    await vulns.create_index([("confidence_bucket", ASCENDING), ("risk_score", DESCENDING)])

    assets = db["assets"]
    await assets.create_index([("host", ASCENDING)], unique=True)

    scan_runs = db["scan_runs"]
    await scan_runs.create_index([("scan_id", ASCENDING)], unique=True)
