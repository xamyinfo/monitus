"""License compliance scanner.

Checks dependency licenses against the project's license policy
and uses AI for license detection and conflict analysis.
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

# SPDX license identifier mapping for common non-standard license names
_LICENSE_MAP: dict[str, str] = {
    "apache": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "mit": "MIT",
    "bsd": "BSD-3-Clause",
    "bsd2": "BSD-2-Clause",
    "bsd3": "BSD-3-Clause",
    "gpl": "GPL-3.0",
    "gpl2": "GPL-2.0",
    "gpl3": "GPL-3.0",
    "lgpl": "LGPL-3.0",
    "lgpl2": "LGPL-2.1",
    "lgpl3": "LGPL-3.0",
    "agpl": "AGPL-3.0",
    "mpl": "MPL-2.0",
    "isc": "ISC",
    "unlicense": "Unlicense",
    "wtfpl": "WTFPL",
    "cc0": "CC0-1.0",
    "python": "Python-2.0",
    "psf": "Python-2.0",
}

# License risk profiles
_COPYLEFT_STRONG = {"GPL-3.0", "GPL-2.0", "AGPL-3.0", "EUPL-1.2"}
_COPYLEFT_WEAK = {"LGPL-2.1", "LGPL-3.0", "MPL-2.0", "EPL-2.0"}


class LicenseScanner(BaseScanner):
    """Check license compliance of project dependencies."""

    name = "license"
    category = "license"
    description = "Evaluate license compliance and identify conflicts"
    uses_ai = True

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        if not ctx.dependencies:
            return findings

        allowed = set(ctx.config.get("allowed_licenses", []))
        warning = set(ctx.config.get("warning_licenses", []))
        blocked = set(ctx.config.get("blocked_licenses", []))

        for ecosystem, components in ctx.dependencies.items():
            for comp in components:
                # Rule-based license check
                for lic in comp.licenses:
                    finding = self._check_license(comp, lic, allowed, warning, blocked)
                    if finding:
                        findings.append(finding)

                # No license declared
                if not comp.licenses:
                    findings.append(Finding(
                        detector=self.name,
                        category=self.category,
                        severity=Severity.MEDIUM,
                        title=f"No license declared: {comp.name}@{comp.version}",
                        description=f"Dependency {comp.name} has no license information. Manual review required.",
                        recommendation="Add license metadata or contact the package maintainer.",
                        file_path=comp.source_file,
                        metadata={"package": comp.name, "version": comp.version},
                    ))

            # AI-powered license analysis
            if ctx.engine and ctx.engine.is_available() and components:
                try:
                    ai_findings = await self._ai_analysis(ctx, ecosystem, components, allowed, warning, blocked)
                    findings.extend(ai_findings)
                except Exception as e:
                    logger.warning(f"AI license analysis failed: {e}")

        return findings

    def _check_license(
        self, comp: Component, lic: str,
        allowed: set[str], warning: set[str], blocked: set[str],
    ) -> Finding | None:
        """Check a single license against the policy."""
        # Normalize to SPDX
        spdx = _LICENSE_MAP.get(lic.lower(), lic)

        if blocked and any(b.lower() in spdx.lower() for b in blocked):
            return Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.CRITICAL,
                title=f"Blocked license: {comp.name} uses {spdx}",
                description=f"Dependency {comp.name}@{comp.version} uses license {spdx}, which is in the blocked list.",
                recommendation=f"Replace {comp.name} with an alternative under a permitted license.",
                file_path=comp.source_file,
                metadata={"package": comp.name, "version": comp.version, "license": spdx, "policy": "blocked"},
            )

        if warning and any(w.lower() in spdx.lower() for w in warning):
            return Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.HIGH,
                title=f"License warning: {comp.name} uses {spdx}",
                description=f"Dependency {comp.name}@{comp.version} uses {spdx}, which requires review.",
                recommendation="Review license obligations; consider alternatives if incompatible.",
                file_path=comp.source_file,
                metadata={"package": comp.name, "version": comp.version, "license": spdx, "policy": "warning"},
            )

        # Check copyleft
        if spdx in _COPYLEFT_STRONG:
            return Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.HIGH,
                title=f"Strong copyleft: {comp.name} uses {spdx}",
                description=f"{spdx} is a strong copyleft license that may require the entire project to be open-sourced under the same license.",
                recommendation="Consult legal counsel. Consider using an alternative under a permissive license.",
                file_path=comp.source_file,
                metadata={"package": comp.name, "version": comp.version, "license": spdx, "copyleft": "strong"},
            )

        return None

    async def _ai_analysis(
        self, ctx: ScanContext, ecosystem: str, components: list[Component],
        allowed: set[str], warning: set[str], blocked: set[str],
    ) -> list[Finding]:
        """Use AI for deeper license analysis."""
        template = get_template("license")

        deps_text = "\n".join(
            f"- **{c.name}** @ {c.version} | License: {', '.join(c.licenses) or 'UNKNOWN'}"
            for c in components
        )

        system, user = template.render(
            allowed_licenses=", ".join(allowed) if allowed else "MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC",
            warning_licenses=", ".join(warning) if warning else "GPL-3.0, LGPL-3.0",
            blocked_licenses=", ".join(blocked) if blocked else "none",
            dependencies=deps_text,
        )

        response = await ctx.engine.infer_from_messages(  # type: ignore[union-attr]
            system_prompt=system,
            user_prompt=user,
            task_type="license",
        )

        data = parse_ai_response(response.text)
        findings = []

        for item in data.get("findings", []):
            if not isinstance(item, dict):
                continue
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.from_string(item.get("risk_level", "medium")),
                title=f"License issue: {item.get('package_name', 'unknown')} — {item.get('issue_type', 'unknown')}",
                description=item.get("description", ""),
                recommendation=item.get("remediation", ""),
                ai_confidence=0.8,
                ai_rationale=json.dumps(item, ensure_ascii=False),
                metadata={
                    "package": item.get("package_name", ""),
                    "license": item.get("license", ""),
                    "issue_type": item.get("issue_type", ""),
                },
            ))

        return findings
