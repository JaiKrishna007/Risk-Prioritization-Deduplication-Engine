"""Shared pytest fixtures with isolated mongomock-motor DB and offline-safe HTTPX."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport
from mongomock_motor import AsyncMongoMockClient

from app.db import ensure_indexes, set_db_for_testing
from app.main import app
from app.services.enrichment import clear_kev_cache


@pytest_asyncio.fixture
async def test_db():
    """Provide an isolated in-memory MongoDB database per test."""
    client = AsyncMongoMockClient()
    db = client["risk_engine_test"]
    await ensure_indexes(db)
    set_db_for_testing(db)
    clear_kev_cache()
    try:
        yield db
    finally:
        clear_kev_cache()
        set_db_for_testing(None)
        client.close()


@pytest.fixture
def mock_offline_enrichment(monkeypatch: pytest.MonkeyPatch):
    """Fail external EPSS/KEV URLs while delegating local testserver calls."""
    original_get = httpx.AsyncClient.get

    async def guarded_get(self: httpx.AsyncClient, url, *args, **kwargs):
        url_str = str(url)
        if (
            url_str.startswith("/")
            or url_str.startswith("http://testserver")
            or url_str.startswith("https://testserver")
        ):
            return await original_get(self, url, *args, **kwargs)
        raise httpx.ConnectTimeout(f"Simulated offline timeout for {url_str}")

    monkeypatch.setattr(httpx.AsyncClient, "get", guarded_get)


@pytest_asyncio.fixture
async def async_client(test_db, mock_offline_enrichment) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to the FastAPI app and isolated test DB."""
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
