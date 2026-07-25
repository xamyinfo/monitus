"""File system utilities."""

import fnmatch
import os
from pathlib import Path
from typing import Optional


# Max file size for analysis (1MB default)
MAX_FILE_SIZE = 1_048_576

# Default exclusion patterns
DEFAULT_EXCLUDE_PATTERNS = [
    "**/node_modules/**",
    "**/vendor/**",
    "**/.git/**",
    "**/__pycache__/**",
    "**/target/**",
    "**/dist/**",
    "**/build/**",
    "**/*.pyc",
    "**/.tox/**",
    "**/.venv/**",
    "**/venv/**",
    "**/.eggs/**",
    "**/*.egg-info/**",
    "**/package-lock.json",
    "**/yarn.lock",
    "**/pnpm-lock.yaml",
]


def should_exclude(path: Path, root: Path, patterns: Optional[list[str]] = None) -> bool:
    """Check if a path should be excluded based on patterns."""
    if patterns is None:
        patterns = DEFAULT_EXCLUDE_PATTERNS
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        return False
    return any(fnmatch.fnmatch(rel, p) for p in patterns)


def collect_files(
    root: str,
    exclude_patterns: Optional[list[str]] = None,
    max_size: int = MAX_FILE_SIZE,
) -> list[Path]:
    """Collect all analyzable files in a directory tree.

    Args:
        root: Root directory path.
        exclude_patterns: Glob patterns to exclude.
        max_size: Maximum file size in bytes.

    Returns:
        List of Path objects for collectible files.
    """
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        return []

    files: list[Path] = []
    for entry in root_path.rglob("*"):
        if not entry.is_file():
            continue
        if should_exclude(entry, root_path, exclude_patterns):
            continue
        try:
            if entry.stat().st_size > max_size:
                continue
        except OSError:
            continue
        files.append(entry)

    return files


def detect_project_type(root: str) -> list[str]:
    """Detect the project type(s) by scanning for known manifest files.

    Args:
        root: Project root directory.

    Returns:
        List of detected language/ecosystem identifiers.
    """
    root_path = Path(root)
    indicators: dict[str, list[str]] = {
        "python": ["requirements.txt", "setup.py", "pyproject.toml", "Pipfile", "poetry.lock"],
        "javascript": ["package.json"],
        "java": ["pom.xml", "build.gradle", "build.gradle.kts"],
        "go": ["go.mod"],
        "rust": ["Cargo.toml"],
    }

    detected = []
    for lang, files in indicators.items():
        if any((root_path / f).exists() for f in files):
            detected.append(lang)

    return detected if detected else ["unknown"]


def get_file_hash(path: Path, algorithm: str = "sha256") -> str:
    """Compute file hash for caching and integrity checks."""
    import hashlib

    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
