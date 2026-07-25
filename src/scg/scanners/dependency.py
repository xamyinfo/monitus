"""Dependency vulnerability scanner.

Checks dependencies against known vulnerability databases (OSV, NVD)
and uses the AI model for deeper vulnerability analysis.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from .base import BaseScanner, ScanContext
from ..core.enums import Severity
from ..core.models import Component, Finding
from ..inference.prompts import get_template, parse_ai_response
from ..utils.logger import get_logger

logger = get_logger(__name__)

# Known vulnerability database — basic built-in mapping
# In production, this would be updated from OSV/NVD feeds
_KNOWN_VULNS: dict[str, list[dict]] = {
    "requests": [
        {
            "cve": "CVE-2023-32681",
            "severity": "medium",
            "cvss": 6.1,
            "description": "Requests proxy bypass via redirects",
            "affected": "<2.31.0",
            "fixed": "2.31.0",
        }
    ],
    "pyyaml": [
        {
            "cve": "CVE-2020-14343",
            "severity": "critical",
            "cvss": 9.8,
            "description": "Arbitrary code execution via FullLoader",
            "affected": "<5.4",
            "fixed": "5.4",
        }
    ],
}


class DependencyScanner(BaseScanner):
    """Scan dependencies for known vulnerabilities.

    Combines rule-based checks against known vulnerability databases
    with AI-powered analysis for deeper insights.
    """

    name = "dependency"
    category = "vulnerability"
    description = "Detect known vulnerabilities in project dependencies"
    uses_ai = True

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        if not ctx.dependencies:
            return findings

        for ecosystem, components in ctx.dependencies.items():
            # Rule-based checks first
            for comp in components:
                rule_findings = self._check_known_vulns(comp)
                findings.extend(rule_findings)

            # AI-powered deep analysis
            if ctx.engine and ctx.engine.is_available():
                try:
                    ai_findings = await self._ai_analysis(ctx, ecosystem, components)
                    findings.extend(ai_findings)
                except Exception as e:
                    logger.warning(f"AI dependency analysis failed: {e}")

        return findings

    def _check_known_vulns(self, comp: Component) -> list[Finding]:
        """Check a component against the built-in vulnerability database."""
        findings = []
        name_lower = comp.name.lower()

        # Check exact match and prefix match
        for key, vulns in _KNOWN_VULNS.items():
            if key in name_lower or name_lower in key:
                for vuln in vulns:
                    findings.append(Finding(
                        detector=self.name,
                        category=self.category,
                        severity=Severity.from_string(vuln["severity"]),
                        title=f"{vuln['cve']}: {comp.name}@{comp.version}",
                        description=vuln["description"],
                        cve_id=vuln["cve"],
                        cvss_score=vuln.get("cvss", 0.0),
                        recommendation=f"Upgrade to {vuln.get('fixed', 'latest version')}",
                        file_path=comp.source_file,
                        metadata={
                            "package": comp.name,
                            "version": comp.version,
                            "affected_versions": vuln.get("affected", ""),
                            "fixed_version": vuln.get("fixed", ""),
                        },
                    ))

        return findings

    async def _ai_analysis(
        self, ctx: ScanContext, ecosystem: str, components: list[Component],
    ) -> list[Finding]:
        """Use AI model for deeper dependency vulnerability analysis."""
        template = get_template("dependency")

        deps_text = "\n".join(
            f"- **{c.name}** @ {c.version} (direct: {c.is_direct}, source: {c.source_file})"
            for c in components
        )

        system, user = template.render(
            language=ecosystem,
            ecosystem=ecosystem,
            dependencies=deps_text,
            advisory_block="",  # Could be populated from OSV queries
        )

        response = await ctx.engine.infer_from_messages(  # type: ignore[union-attr]
            system_prompt=system,
            user_prompt=user,
            task_type="dependency",
        )

        data = parse_ai_response(response.text)
        findings = []

        for item in data.get("findings", []):
            if not isinstance(item, dict):
                continue
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.from_string(item.get("severity", "info")),
                title=f"{item.get('cve_id', 'VULN')}: {item.get('package_name', 'unknown')}",
                description=item.get("description", ""),
                cve_id=item.get("cve_id", ""),
                cvss_score=float(item.get("cvss_score", 0)),
                recommendation=item.get("remediation", ""),
                ai_confidence=float(item.get("confidence", 0.5)),
                ai_rationale=json.dumps(item, ensure_ascii=False),
                references=item.get("references", []),
                metadata={
                    "package": item.get("package_name", ""),
                    "version": item.get("package_version", ""),
                    "fixed_version": item.get("fixed_version", ""),
                },
            ))

        return findings
