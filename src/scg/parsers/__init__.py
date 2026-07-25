"""Parser discovery and auto-detection."""

from __future__ import annotations

from pathlib import Path

from .base import BaseParser
from .python import PythonParser
from .javascript import JavaScriptParser
from .java import JavaParser
from .go_rust import GoParser, RustParser
from ..core.models import Component


# All available parsers
_ALL_PARSERS: list[BaseParser] = [
    PythonParser(),
    JavaScriptParser(),
    JavaParser(),
    GoParser(),
    RustParser(),
]


def get_parsers_for_project(root: str | Path) -> list[BaseParser]:
    """Discover which parsers apply to a project.

    Args:
        root: Project root directory.

    Returns:
        List of applicable parsers.
    """
    root_path = Path(root)
    return [p for p in _ALL_PARSERS if p.can_handle(root_path)]


def parse_all_dependencies(root: str | Path) -> dict[str, list[Component]]:
    """Parse all dependencies from a project using all applicable parsers.

    Args:
        root: Project root directory.

    Returns:
        Dict mapping ecosystem name to list of Component objects.
    """
    root_path = Path(root)
    result: dict[str, list[Component]] = {}
    for parser in get_parsers_for_project(root_path):
        components = parser.parse(root_path)
        if components:
            result[parser.ecosystem] = components
    return result


def get_parser_by_ecosystem(ecosystem: str) -> BaseParser | None:
    """Get a parser by ecosystem name."""
    for p in _ALL_PARSERS:
        if p.ecosystem == ecosystem.lower():
            return p
    return None
