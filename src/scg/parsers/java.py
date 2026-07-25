"""Java dependency parser (pom.xml, build.gradle)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .base import BaseParser
from ..core.models import Component


class JavaParser(BaseParser):
    """Parse Java project dependencies from Maven/Gradle files."""

    name = "java"
    ecosystem = "maven"
    manifest_files = ["pom.xml", "build.gradle", "build.gradle.kts"]

    def parse(self, root: Path) -> list[Component]:
        components: list[Component] = []

        pom = root / "pom.xml"
        if pom.exists():
            components.extend(self._parse_pom(pom))

        for gradle_file in ("build.gradle", "build.gradle.kts"):
            gf = root / gradle_file
            if gf.exists():
                components.extend(self._parse_gradle(gf))

        return self._deduplicate(components)

    def _parse_pom(self, path: Path) -> list[Component]:
        """Parse Maven pom.xml for dependencies."""
        components = []
        try:
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            tree = ET.parse(str(path))
            root_el = tree.getroot()

            for dep in root_el.findall(".//m:dependency", ns):
                gid = dep.findtext("m:groupId", default="", namespaces=ns)
                aid = dep.findtext("m:artifactId", default="", namespaces=ns)
                ver = dep.findtext("m:version", default="unknown", namespaces=ns)
                if gid and aid:
                    name = f"{gid}:{aid}"
                    # Resolve version from properties or dependency management
                    if ver.startswith("${"):
                        prop_key = ver[2:-1]
                        prop = root_el.findtext(f".//m:{prop_key}", default=ver, namespaces=ns)
                        ver = prop
                    components.append(Component(
                        name=name,
                        version=ver,
                        ecosystem=self.ecosystem,
                        purl=f"pkg:maven/{gid}/{aid}@{ver}",
                        is_direct=True,
                        source_file=str(path),
                    ))
        except ET.ParseError:
            pass
        return components

    def _parse_gradle(self, path: Path) -> list[Component]:
        """Parse Gradle build files for dependencies (simple regex approach)."""
        components = []
        try:
            with open(path) as f:
                content = f.read()
        except IOError:
            return components

        # Match: implementation 'group:name:version'
        # Match: compile 'group:name:version'
        # Match: testImplementation 'group:name:version'
        pattern = re.compile(
            r"(?:implementation|api|compile|runtimeOnly|testImplementation)\s+['\"]"
            r"([^'\"]+)['\"]\s*$",
            re.MULTILINE,
        )
        for match in pattern.finditer(content):
            spec = match.group(1)
            # Could be: "group:name:version" or "group:name:version" or just "group:name"
            parts = spec.split(":")
            if len(parts) >= 2:
                gid = parts[0]
                aid = parts[1]
                ver = parts[2] if len(parts) >= 3 else "unknown"
                name = f"{gid}:{aid}"
                components.append(Component(
                    name=name,
                    version=ver,
                    ecosystem=self.ecosystem,
                    purl=f"pkg:maven/{gid}/{aid}@{ver}",
                    is_direct=True,
                    source_file=str(path),
                ))

        return components

    def _deduplicate(self, components: list[Component]) -> list[Component]:
        seen: set[str] = set()
        result = []
        for c in components:
            key = c.name
            if key not in seen:
                seen.add(key)
                result.append(c)
        return result
