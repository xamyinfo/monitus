"""SBOM generator and analyzer.

Generates Software Bill of Materials in CycloneDX or SPDX format
and uses AI to enrich and analyze the SBOM.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from .base import BaseScanner, ScanContext
from ..core.enums import Severity
from ..core.models import Component, Finding, SBOM
from ..inference.prompts import get_template, parse_ai_response
from ..utils.logger import get_logger

logger = get_logger(__name__)


class SBOMScanner(BaseScanner):
    """Generate and analyze Software Bill of Materials."""

    name = "sbom"
    category = "sbom"
    description = "Generate and analyze Software Bill of Materials"
    uses_ai = True

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        # Build SBOM from parsed dependencies
        sbom = self._generate_sbom(ctx)
        if not sbom or not sbom.components:
            return findings

        # Store SBOM in context for later use (e.g., report generation)
        ctx.metadata["sbom"] = sbom

        # Summary finding
        findings.append(Finding(
            detector=self.name,
            category=self.category,
            severity=Severity.INFO,
            title=f"SBOM generated: {sbom.total_components()} components",
            description=f"Generated {sbom.format} SBOM with {sbom.total_components()} components across {len(ctx.dependencies)} ecosystems.",
            recommendation="Review SBOM components for security and compliance.",
            metadata={
                "sbom_id": sbom.id,
                "format": sbom.format,
                "component_count": sbom.total_components(),
            },
        ))

        # AI-powered SBOM enrichment
        if ctx.engine and ctx.engine.is_available():
            try:
                enriched = await self._ai_enrich(ctx, sbom)
                findings.extend(enriched)
            except Exception as e:
                logger.warning(f"AI SBOM enrichment failed: {e}")

        return findings

    def _generate_sbom(self, ctx: ScanContext) -> SBOM:
        """Generate an SBOM from parsed dependencies."""
        all_components: list[Component] = []
        for components in ctx.dependencies.values():
            all_components.extend(components)

        if not all_components:
            return SBOM()

        fmt = ctx.config.get("default_format", "cyclonedx")
        return SBOM(
            spec_version="CycloneDX-1.5" if fmt == "cyclonedx" else "SPDX-2.3",
            format=fmt,
            components=all_components,
            scan_id=ctx.metadata.get("scan_id", ""),
        )

    def export_cyclonedx(self, sbom: SBOM) -> dict[str, Any]:
        """Export SBOM in CycloneDX 1.5 JSON format."""
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{sbom.id}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.utcnow().isoformat(),
                "tools": [{"vendor": "Monitus", "name": "scg", "version": "0.1.0"}],
            },
            "components": [
                {
                    "type": "library",
                    "name": c.name,
                    "version": c.version,
                    "purl": c.to_purl_str(),
                    "licenses": [{"license": {"id": lic}} for lic in c.licenses] if c.licenses else [],
                }
                for c in sbom.components
            ],
        }

    def export_spdx(self, sbom: SBOM) -> dict[str, Any]:
        """Export SBOM in SPDX 2.3 JSON format."""
        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": f"https://scg/spdx/{sbom.id}",
            "name": "Monitus SBOM",
            "creationInfo": {
                "created": datetime.utcnow().isoformat() + "Z",
                "creators": ["Tool: Monitus-0.1.0"],
            },
            "packages": [
                {
                    "SPDXID": f"SPDXRef-{i}",
                    "name": c.name,
                    "versionInfo": c.version,
                    "supplier": c.supplier if c.supplier else "NOASSERTION",
                    "licenseConcluded": c.licenses[0] if c.licenses else "NOASSERTION",
                    "licenseDeclared": c.licenses[0] if c.licenses else "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE_MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": c.to_purl_str(),
                        }
                    ],
                }
                for i, c in enumerate(sbom.components)
            ],
        }

    async def _ai_enrich(self, ctx: ScanContext, sbom: SBOM) -> list[Finding]:
        """Use AI to enrich SBOM components with additional metadata."""
        template = get_template("sbom")

        comps_text = "\n".join(
            f"- **{c.name}** @ {c.version} | PURL: {c.to_purl_str()} | License: {', '.join(c.licenses) or 'UNKNOWN'}"
            for c in sbom.components[:50]  # Limit for context
        )

        system, user = template.render(components=comps_text)

        response = await ctx.engine.infer_from_messages(  # type: ignore[union-attr]
            system_prompt=system,
            user_prompt=user,
            task_type="sbom",
        )

        data = parse_ai_response(response.text)
        findings = []

        # Check for deprecated or unmaintained packages
        for comp in data.get("enriched_components", []):
            if not isinstance(comp, dict):
                continue

            if comp.get("deprecated"):
                findings.append(Finding(
                    detector=self.name,
                    category=self.category,
                    severity=Severity.HIGH,
                    title=f"Deprecated package: {comp.get('name', 'unknown')}",
                    description=f"Package {comp.get('name')} is deprecated. Recommended alternative: {comp.get('recommended_alternative', 'none')}",
                    recommendation=f"Migrate to {comp.get('recommended_alternative', 'a maintained alternative')}.",
                    ai_confidence=0.85,
                    ai_rationale=json.dumps(comp, ensure_ascii=False),
                ))

            # Flag unmaintained packages
            if comp.get("is_maintained") is False:
                findings.append(Finding(
                    detector=self.name,
                    category=self.category,
                    severity=Severity.MEDIUM,
                    title=f"Unmaintained package: {comp.get('name', 'unknown')}",
                    description=f"Package {comp.get('name')} appears to be unmaintained (last release: {comp.get('last_release_date', 'unknown')}).",
                    recommendation="Consider switching to an actively maintained alternative.",
                    ai_confidence=0.7,
                    metadata=comp,
                ))

        return findings
