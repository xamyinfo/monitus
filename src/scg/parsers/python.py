"""Python dependency parser (requirements.txt, pyproject.toml, Pipfile, poetry.lock)."""

from __future__ import annotations

import configparser
import re
from pathlib import Path
from typing import Any

from .base import BaseParser
from ..core.models import Component


class PythonParser(BaseParser):
    """Parse Python project dependencies."""

    name = "python"
    ecosystem = "pypi"
    manifest_files = [
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "Poetry.lock",
        "poetry.lock",
    ]

    def parse(self, root: Path) -> list[Component]:
        components: list[Component] = []

        # requirements.txt
        req_file = root / "requirements.txt"
        if req_file.exists():
            components.extend(self._parse_requirements(req_file))

        # pyproject.toml
        pyproj = root / "pyproject.toml"
        if pyproj.exists():
            components.extend(self._parse_pyproject(pyproj))

        # Pipfile
        pipfile = root / "Pipfile"
        if pipfile.exists():
            components.extend(self._parse_pipfile(pipfile))

        # setup.cfg
        setup_cfg = root / "setup.cfg"
        if setup_cfg.exists():
            components.extend(self._parse_setup_cfg(setup_cfg))

        return self._deduplicate(components)

    def _parse_requirements(self, path: Path) -> list[Component]:
        """Parse requirements.txt format."""
        components = []
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("-"):
                        continue

                    # Handle various formats:
                    # package==1.0
                    # package>=1.0,<2.0
                    # package[extra]==1.0
                    # -e git+https://...
                    match = re.match(
                        r"^([a-zA-Z0-9_\-\.]+)(?:\[.*?\])?\s*([><=!~]+\s*[0-9\.\*,\s><=!~]*)?",
                        line,
                    )
                    if match:
                        name = match.group(1)
                        version_str = match.group(2) if match.group(2) else ""
                        version = self.parse_version(version_str) if version_str else "unknown"

                        components.append(Component(
                            name=name,
                            version=version,
                            ecosystem=self.ecosystem,
                            purl=self.build_purl(name, version),
                            is_direct=True,
                            source_file=str(path),
                        ))
        except Exception:
            pass
        return components

    def _parse_pyproject(self, path: Path) -> list[Component]:
        """Parse pyproject.toml for Poetry or PEP 621 dependencies."""
        components = []
        try:
            import tomli
            with open(path, "rb") as f:
                data = tomli.load(f)
        except Exception:
            return components

        # Poetry format
        poetry = data.get("tool", {}).get("poetry", {})
        for section in ("dependencies", "dev-dependencies"):
            deps = poetry.get(section, {})
            if isinstance(deps, dict):
                for name, spec in deps.items():
                    if name.lower() == "python":
                        continue
                    version = "unknown"
                    if isinstance(spec, str):
                        version = self.parse_version(spec)
                    elif isinstance(spec, dict):
                        version = spec.get("version", "unknown")

                    components.append(Component(
                        name=name,
                        version=version,
                        ecosystem=self.ecosystem,
                        purl=self.build_purl(name, version),
                        is_direct=True,
                        source_file=str(path),
                    ))

        # PEP 621 format
        project = data.get("project", {})
        for dep_list in (project.get("dependencies", []),):
            if isinstance(dep_list, list):
                for dep in dep_list:
                    match = re.match(r"^([a-zA-Z0-9_\-\.]+)", dep)
                    if match:
                        name = match.group(1)
                        components.append(Component(
                            name=name,
                            version="unknown",
                            ecosystem=self.ecosystem,
                            purl=self.build_purl(name, "unknown"),
                            is_direct=True,
                            source_file=str(path),
                        ))

        return components

    def _parse_pipfile(self, path: Path) -> list[Component]:
        """Parse Pipfile (TOML format)."""
        components = []
        try:
            import tomli
            with open(path, "rb") as f:
                data = tomli.load(f)
        except Exception:
            return components

        for section in ("packages", "dev-packages"):
            deps = data.get(section, {})
            for name, spec in deps.items():
                version = "unknown"
                if isinstance(spec, str):
                    version = self.parse_version(spec)
                elif isinstance(spec, dict):
                    version = spec.get("version", "unknown")

                components.append(Component(
                    name=name,
                    version=version,
                    ecosystem=self.ecosystem,
                    purl=self.build_purl(name, version),
                    is_direct=True,
                    source_file=str(path),
                ))

        return components

    def _parse_setup_cfg(self, path: Path) -> list[Component]:
        """Parse setup.cfg for install_requires."""
        components = []
        try:
            cfg = configparser.ConfigParser()
            cfg.read(str(path))
            raw = cfg.get("options", "install_requires", fallback="")
            for dep in raw.splitlines():
                dep = dep.strip()
                if dep:
                    match = re.match(r"^([a-zA-Z0-9_\-\.]+)", dep)
                    if match:
                        name = match.group(1)
                        components.append(Component(
                            name=name,
                            version="unknown",
                            ecosystem=self.ecosystem,
                            purl=self.build_purl(name, "unknown"),
                            is_direct=True,
                            source_file=str(path),
                        ))
        except Exception:
            pass
        return components

    def _deduplicate(self, components: list[Component]) -> list[Component]:
        """Remove duplicate components by name (keep first occurrence)."""
        seen: set[str] = set()
        result = []
        for c in components:
            key = c.name.lower()
            if key not in seen:
                seen.add(key)
                result.append(c)
        return result
