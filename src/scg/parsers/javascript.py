"""JavaScript/TypeScript dependency parser (package.json)."""

from __future__ import annotations

import json
from pathlib import Path

from .base import BaseParser
from ..core.models import Component


class JavaScriptParser(BaseParser):
    """Parse JavaScript/TypeScript project dependencies from package.json."""

    name = "javascript"
    ecosystem = "npm"
    manifest_files = ["package.json"]

    def parse(self, root: Path) -> list[Component]:
        components: list[Component] = []

        pkg_json = root / "package.json"
        if not pkg_json.exists():
            return components

        try:
            with open(pkg_json) as f:
                data = json.load(f)
        except (json.JSONDecodeError, IOError):
            return components

        # Dependencies
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for name, spec in deps.items():
                    version = self.parse_version(str(spec)) if isinstance(spec, str) else "unknown"
                    components.append(Component(
                        name=name,
                        version=version,
                        ecosystem=self.ecosystem,
                        purl=self.build_purl(name, version),
                        is_direct=section == "dependencies",
                        source_file=str(pkg_json),
                    ))

        return self._deduplicate(components)

    def _deduplicate(self, components: list[Component]) -> list[Component]:
        seen: set[str] = set()
        result = []
        for c in components:
            key = c.name
            if key not in seen:
                seen.add(key)
                result.append(c)
        return result
