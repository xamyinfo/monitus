"""Go and Rust dependency parsers."""

from __future__ import annotations

import re
from pathlib import Path

from .base import BaseParser
from ..core.models import Component


class GoParser(BaseParser):
    """Parse Go module dependencies from go.mod."""

    name = "go"
    ecosystem = "golang"
    manifest_files = ["go.mod"]

    def parse(self, root: Path) -> list[Component]:
        components: list[Component] = []
        go_mod = root / "go.mod"
        if not go_mod.exists():
            return components

        try:
            with open(go_mod) as f:
                content = f.read()
        except IOError:
            return components

        # Match: require ( ... ) block
        require_block = re.compile(r"require\s*\(\s*(.*?)\s*\)", re.DOTALL)
        # Match single require line: require module/name v1.2.3
        require_line = re.compile(r"require\s+(\S+)\s+(\S+)")

        # Find block first
        for block_match in require_block.finditer(content):
            for line in block_match.group(1).splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    name = parts[0]
                    version = parts[1]
                    components.append(Component(
                        name=name, version=version,
                        ecosystem=self.ecosystem,
                        purl=f"pkg:golang/{name}@{version}",
                        is_direct=True, source_file=str(go_mod),
                    ))

        # Find single-line require statements
        for match in require_line.finditer(content):
            name = match.group(1)
            version = match.group(2)
            components.append(Component(
                name=name, version=version,
                ecosystem=self.ecosystem,
                purl=f"pkg:golang/{name}@{version}",
                is_direct=True, source_file=str(go_mod),
            ))

        return self._deduplicate(components)

    def _deduplicate(self, components: list[Component]) -> list[Component]:
        seen: set[str] = set()
        result = []
        for c in components:
            if c.name not in seen:
                seen.add(c.name)
                result.append(c)
        return result


class RustParser(BaseParser):
    """Parse Rust dependencies from Cargo.toml."""

    name = "rust"
    ecosystem = "cargo"
    manifest_files = ["Cargo.toml"]

    def parse(self, root: Path) -> list[Component]:
        components: list[Component] = []
        cargo_toml = root / "Cargo.toml"
        if not cargo_toml.exists():
            return components

        try:
            import tomli
            with open(cargo_toml, "rb") as f:
                data = tomli.load(f)
        except Exception:
            return components

        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for name, spec in deps.items():
                    version = "unknown"
                    if isinstance(spec, str):
                        version = self.parse_version(spec)
                    elif isinstance(spec, dict):
                        version = spec.get("version", "unknown")

                    components.append(Component(
                        name=name, version=version,
                        ecosystem=self.ecosystem,
                        purl=f"pkg:cargo/{name}@{version}",
                        is_direct=section == "dependencies",
                        source_file=str(cargo_toml),
                    ))

        return components
