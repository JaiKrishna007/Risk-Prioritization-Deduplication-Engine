"""Asset exposure & criticality schema (Frozen Checkpoint 1 Contract)."""

from typing import Literal

from pydantic import BaseModel, Field

AssetExposure = Literal["public", "internal"]
AssetCriticality = Literal["critical", "high", "medium", "low"]


class AssetCreate(BaseModel):
    """Request body for POST /api/assets."""

    host: str
    name: str
    exposure: AssetExposure
    criticality: AssetCriticality
    tags: list[str] = Field(default_factory=list)


class AssetUpdate(BaseModel):
    """Request body for PATCH /api/assets/{host}."""

    name: str | None = None
    exposure: AssetExposure | None = None
    criticality: AssetCriticality | None = None
    tags: list[str] | None = None


class AssetResponse(BaseModel):
    """API response schema for registered assets."""

    id: str
    host: str
    name: str
    exposure: AssetExposure
    criticality: AssetCriticality
    tags: list[str] = Field(default_factory=list)
