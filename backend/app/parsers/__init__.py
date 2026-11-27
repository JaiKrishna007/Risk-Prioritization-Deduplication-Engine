"""Scanner report parsers."""

from app.parsers.base import BaseParser
from app.parsers.nuclei import NucleiParser
from app.parsers.sarif import SarifParser
from app.parsers.trivy import TrivyParser
from app.parsers.zap import ZapParser

__all__ = [
    "BaseParser",
    "NucleiParser",
    "SarifParser",
    "TrivyParser",
    "ZapParser",
]
