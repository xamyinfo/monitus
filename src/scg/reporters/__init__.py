"""Reporter factory — instantiate reporter by format."""

from .base import BaseReporter
from .json_reporter import JSONReporter
from .html_reporter import HTMLReporter
from .sarif_reporter import SARIFReporter
from .markdown_reporter import MarkdownReporter

_REPORTERS: dict[str, type[BaseReporter]] = {
    "json": JSONReporter,
    "html": HTMLReporter,
    "sarif": SARIFReporter,
    "markdown": MarkdownReporter,
}


def get_reporter(fmt: str) -> BaseReporter:
    """Get a reporter instance by format name."""
    fmt_lower = fmt.lower()
    if fmt_lower not in _REPORTERS:
        raise ValueError(f"Unknown report format: {fmt}. Available: {list(_REPORTERS.keys())}")
    return _REPORTERS[fmt_lower]()


def get_available_formats() -> list[str]:
    """Return list of available report formats."""
    return list(_REPORTERS.keys())
