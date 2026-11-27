"""Abstract base class and shared helpers for scanner report parsers."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any

logger = logging.getLogger(__name__)


class BaseParser(ABC):
    """Abstract base parser that all scanner-specific parsers must inherit from."""

    tool_name: str = ""

    @abstractmethod
    def parse(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse raw scanner report bytes into a list of intermediate finding dicts.

        Must raise ``ValueError`` if the root payload cannot be decoded or parsed.
        Individual malformed alert/result entries must be logged and skipped.
        """

    @staticmethod
    def decode_utf8(raw_bytes: bytes) -> str:
        """Decode raw bytes as UTF-8 (with BOM tolerance), raising ValueError on failure."""
        if not raw_bytes or not raw_bytes.strip():
            raise ValueError("Empty scan payload")
        try:
            return raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Scan payload is not valid UTF-8: {exc}") from exc

    @classmethod
    def load_json_root(cls, raw_bytes: bytes) -> Any:
        """Decode bytes and parse root JSON payload, raising ValueError on failure."""
        text = cls.decode_utf8(raw_bytes)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON root payload: {exc}") from exc
