"""Abstract reporter base class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ..core.models import ScanResult


class BaseReporter(ABC):
    """Abstract base class for report generators."""

    format: str = "text"
    content_type: str = "text/plain"

    @abstractmethod
    def generate(self, result: ScanResult) -> str:
        """Generate a report string from a scan result.

        Args:
            result: The completed scan result.

        Returns:
            Report content as a string.
        """
        ...

    def write(self, result: ScanResult, path: Path) -> None:
        """Write the report to a file.

        Args:
            result: The completed scan result.
            path: Output file path.
        """
        content = self.generate(result)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def generate_summary(self, result: ScanResult) -> dict:
        """Generate a summary dict for dashboard/API use."""
        return result.summary()
