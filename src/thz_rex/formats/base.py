"""Base interface for pluggable Format Adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class FormatAdapter(ABC):
    """Abstract base class for binary/container format adapters."""

    family: str = "unknown"
    name: str = "unknown"
    priority: int = 100

    @abstractmethod
    def can_handle(self, path: Path, header: bytes) -> bool:
        """Return True if this adapter handles the given file."""

    @abstractmethod
    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        """Parse format-specific headers, sections, symbols, and metadata."""
