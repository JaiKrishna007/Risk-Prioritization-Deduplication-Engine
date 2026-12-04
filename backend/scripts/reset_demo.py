"""1-Command Demo Reset Script: clears vulnerabilities/scan_runs and seeds default assets."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

# Allow running directly as `python scripts/reset_demo.py` from backend/
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402
from app.db import close_db, connect_db  # noqa: E402

DEMO_ASSETS = [
    {
        "host": "localhost:3000",
        "name": "OWASP Juice Shop (Local Public Demo)",
        "exposure": "public",
        "criticality": "critical",
        "tags": ["demo", "web"],
    },
    {
        "host": "payment-api",
        "name": "Payment Processing API (CI/CD Target)",
        "exposure": "public",
        "criticality": "critical",
        "tags": ["payments", "pci"],
    },
    {
        "host": "intern-test-vm",
        "name": "Internal QA / Intern Test VM",
        "exposure": "internal",
        "criticality": "low",
        "tags": ["qa", "sandbox"],
    },
]


async def reset_demo() -> None:
    db = await connect_db()
    try:
        vuln_del = await db["vulnerabilities"].delete_many({})
        scan_del = await db["scan_runs"].delete_many({})
        await db["assets"].delete_many({})
        await db["assets"].insert_many(DEMO_ASSETS)
        print(
            f"[reset_demo] Database '{settings.database_name}' reset complete: "
            f"deleted {vuln_del.deleted_count} vulnerabilities, "
            f"{scan_del.deleted_count} scan_runs; "
            f"seeded {len(DEMO_ASSETS)} assets (localhost:3000, payment-api, intern-test-vm)."
        )
    finally:
        await close_db()


if __name__ == "__main__":
    asyncio.run(reset_demo())
