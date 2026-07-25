"""Scanner registry for plugin discovery and management."""

from __future__ import annotations

from .base import BaseScanner

# Import all scanner implementations
from .dependency import DependencyScanner
from .license import LicenseScanner
from .sbom import SBOMScanner
from .malware import MalwareScanner
from .posture import PostureScanner


class ScannerRegistry:
    """Registry of available security scanners.

    Provides discovery, lookup, and filtering of scanner plugins.
    """

    def __init__(self):
        self._scanners: dict[str, type[BaseScanner]] = {}
        self._discover()

    def _discover(self) -> None:
        """Discover and register built-in scanners."""
        builtins: list[type[BaseScanner]] = [
            DependencyScanner,
            LicenseScanner,
            SBOMScanner,
            MalwareScanner,
            PostureScanner,
        ]
        for scanner_cls in builtins:
            self.register(scanner_cls)

    def register(self, scanner_cls: type[BaseScanner]) -> None:
        """Register a scanner class."""
        self._scanners[scanner_cls.name] = scanner_cls

    def get(self, name: str) -> type[BaseScanner] | None:
        """Get a scanner class by name."""
        return self._scanners.get(name)

    def list_all(self) -> list[type[BaseScanner]]:
        """List all registered scanner classes."""
        return list(self._scanners.values())

    def list_names(self) -> list[str]:
        """List all registered scanner names."""
        return list(self._scanners.keys())

    def list_by_category(self, category: str) -> list[type[BaseScanner]]:
        """List scanners by category."""
        return [s for s in self._scanners.values() if s.category == category]

    def create_instance(self, name: str) -> BaseScanner | None:
        """Create a scanner instance by name."""
        cls = self.get(name)
        if cls:
            return cls()
        return None

    def create_all(self, names: list[str] | None = None) -> list[BaseScanner]:
        """Create instances of scanners by name, or all if names is None."""
        if names is None:
            names = self.list_names()
        return [self.create_instance(n) for n in names if self.create_instance(n)]

    def filter_for_context(
        self, names: list[str] | None = None
    ) -> list[BaseScanner]:
        """Create scanner instances filtered by name list."""
        return self.create_all(names)
