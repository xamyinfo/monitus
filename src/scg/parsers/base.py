"""Abstract base class for project/dependency parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from ..core.models import Component


class BaseParser(ABC):
    """Abstract parser for project dependency files."""

    name: str = "base"
    ecosystem: str = "generic"
    # Manifest files that indicate this parser should be used
    manifest_files: list[str] = []

    @abstractmethod
    def parse(self, root: Path) -> list[Component]:
        """Parse dependency information from the project root.

        Args:
            root: Project root directory.

        Returns:
            List of parsed Component objects.
        """
        ...

    def can_handle(self, root: Path) -> bool:
        """Check if this parser applies to the given project."""
        return any((root / f).exists() for f in self.manifest_files)

    @staticmethod
    def parse_version(version_str: str) -> str:
        """Normalize a version string."""
        return version_str.strip().lstrip("^~>=<!= ")

    def build_purl(self, name: str, version: str) -> str:
        """Build a Package URL for a component."""
        ns = self.ecosystem.lower()
        if ns == "pypi":
            return f"pkg:pypi/{name.lower().replace('_', '-')}@{version}"
        if ns == "npm":
            return f"pkg:npm/{name}@{version}"
        if ns == "maven":
            parts = name.split(":")
            if len(parts) == 2:
                return f"pkg:maven/{parts[0]}/{parts[1]}@{version}"
            return f"pkg:maven/{name}@{version}"
        if ns in ("go", "golang"):
            return f"pkg:golang/{name}@{version}"
        if ns == "cargo":
            return f"pkg:cargo/{name}@{version}"
        return f"pkg:generic/{name}@{version}"
