"""Base scanner abstract class and data structures."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..core.models import Component, Finding
from ..inference.engine import InferenceEngine


@dataclass
class ScanContext:
    """Context passed to each scanner during execution."""

    project_path: str
    project_name: str = ""
    files: list[Path] = field(default_factory=list)
    dependencies: dict[str, list[Component]] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    engine: Optional[InferenceEngine] = None
    metadata: dict[str, Any] = field(default_factory=dict)


class BaseScanner(ABC):
    """Abstract base class for all security scanners.

    Each scanner is a plugin that analyzes the project from a specific
    security angle and returns a list of Findings.
    """

    # Class-level metadata
    name: str = "base"
    category: str = "general"
    description: str = ""
    uses_ai: bool = False

    @abstractmethod
    async def scan(self, ctx: ScanContext) -> list[Finding]:
        """Execute the scan and return findings.

        Args:
            ctx: The scan context with project information and optional inference engine.

        Returns:
            List of security findings.
        """
        ...

    def can_handle(self, ctx: ScanContext) -> bool:
        """Check if this scanner is applicable to the given context.

        Override to add language-specific or config-based filtering.
        """
        return True
