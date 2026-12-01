"""Asset inventory endpoints: GET/POST/PATCH /api/assets."""

from fastapi import APIRouter, HTTPException
from pymongo import ReturnDocument

from app.db import get_db
from app.models.asset import AssetCreate, AssetResponse, AssetUpdate
from app.services.rescorer import rescore_all_vulnerabilities

router = APIRouter(prefix="/api/assets", tags=["assets"])


def _doc_to_response(doc: dict) -> AssetResponse:
    """Convert a MongoDB asset document to AssetResponse."""
    return AssetResponse(
        id=str(doc["_id"]),
        host=doc["host"],
        name=doc["name"],
        exposure=doc["exposure"],
        criticality=doc["criticality"],
        tags=doc.get("tags", []),
    )


@router.get("", response_model=list[AssetResponse])
async def list_assets() -> list[AssetResponse]:
    """List all registered assets."""
    db = get_db()
    docs = await db["assets"].find({}).to_list(length=1000)
    return [_doc_to_response(doc) for doc in docs]


@router.post("", response_model=AssetResponse, status_code=201)
async def register_asset(payload: AssetCreate) -> AssetResponse:
    """Register or update an asset's exposure, criticality, and tags by host."""
    host_normalized = payload.host.strip().lower()
    clean_tags = [t.strip() for t in payload.tags if t.strip()]
    db = get_db()
    doc = await db["assets"].find_one_and_update(
        {"host": host_normalized},
        {
            "$set": {
                "host": host_normalized,
                "name": payload.name.strip(),
                "exposure": payload.exposure,
                "criticality": payload.criticality,
                "tags": clean_tags,
            }
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return _doc_to_response(doc)


@router.patch("/{host:path}", response_model=AssetResponse)
async def update_asset(host: str, payload: AssetUpdate) -> AssetResponse:
    """Update an existing asset and rescore all vulnerabilities on that host."""
    host_normalized = host.strip().lower()
    updates: dict[str, object] = {}
    if payload.name is not None:
        updates["name"] = payload.name.strip()
    if payload.exposure is not None:
        updates["exposure"] = payload.exposure
    if payload.criticality is not None:
        updates["criticality"] = payload.criticality
    if payload.tags is not None:
        updates["tags"] = [t.strip() for t in payload.tags if t.strip()]

    if not updates:
        raise HTTPException(status_code=400, detail="No asset fields provided to update")

    db = get_db()
    doc = await db["assets"].find_one_and_update(
        {"host": host_normalized},
        {"$set": updates},
        return_document=ReturnDocument.AFTER,
    )
    if doc is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    await rescore_all_vulnerabilities(db, host_filter=host_normalized)
    return _doc_to_response(doc)
