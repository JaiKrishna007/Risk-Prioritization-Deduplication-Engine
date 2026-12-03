"""Env vars & scoring weights."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    mongodb_uri: str = "mongodb://localhost:27017"
    database_name: str = "risk_engine"

    epss_api_url: str = "https://api.first.org/data/v1/epss"
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    http_timeout_seconds: float = 5.0

    fallback_dir: Path = REPO_ROOT / "fallback_data"
    cors_origins: list[str] = ["http://localhost:3000"]

    weight_cvss: float = 0.35
    weight_epss: float = 0.30
    weight_kev: float = 0.20
    weight_asset: float = 0.15

    fuzzy_match_threshold: float = 85.0
    kev_epss_override_threshold: float = 0.50

    # Phase 4: Continuous Re-Scoring & Optional LLM Remediation Assistant
    enable_scheduler: bool = True
    rescore_interval_minutes: int = 60
    gemini_api_key: str | None = None
    openai_api_key: str | None = None


settings = Settings()
