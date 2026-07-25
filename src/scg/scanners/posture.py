"""AI-powered security posture assessment scanner.

Evaluates the overall security posture of a project across multiple dimensions
using the fine-tuned Qwen model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .base import BaseScanner, ScanContext
from ..core.enums import Severity
from ..core.models import Finding
from ..inference.prompts import get_template, parse_ai_response
from ..utils.logger import get_logger

logger = get_logger(__name__)

# Security-relevant file patterns to sample for posture analysis
_SECURITY_RELEVANT_PATTERNS = [
    # Config files
    "**/config*.{py,js,ts,yaml,yml,json,toml,env}",
    "**/settings*.{py,js,ts,yaml,yml,json}",
    "**/.env*",
    "**/docker-compose*.{yaml,yml}",
    "**/Dockerfile*",
    "**/Makefile",
    # Auth files
    "**/auth*.{py,js,ts,go,rs,java}",
    "**/login*.{py,js,ts,go,rs,java}",
    "**/session*.{py,js,ts,go,rs,java}",
    "**/password*.{py,js,ts,go,rs,java}",
    # Crypto files
    "**/crypto*.{py,js,ts,go,rs,java}",
    "**/cipher*.{py,js,ts,go,rs,java}",
    "**/hash*.{py,js,ts,go,rs,java}",
    # CI/CD
    "**/.github/workflows/*.{yaml,yml}",
    "**/.gitlab-ci*.{yaml,yml}",
    "**/Jenkinsfile*",
]

_MAX_SAMPLE_FILES = 10
_MAX_SAMPLE_SIZE = 3000  # chars per file


class PostureScanner(BaseScanner):
    """AI-powered security posture assessment across multiple dimensions."""

    name = "posture"
    category = "posture"
    description = "Comprehensive security posture assessment using AI"
    uses_ai = True

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        if not ctx.files:
            return findings

        # Gather security-relevant code samples
        samples = self._sample_security_files(ctx.files)

        # Compute basic metrics
        total_files = len(ctx.files)
        dep_count = 0
        for comps in ctx.dependencies.values():
            dep_count += sum(1 for c in comps if c.is_direct)

        # Gather pre-scan findings summary
        pre_summary = self._summarize_context(ctx)

        # AI-powered posture assessment
        if ctx.engine and ctx.engine.is_available():
            try:
                ai_findings = await self._ai_assessment(
                    ctx, samples, total_files, dep_count, pre_summary,
                )
                findings.extend(ai_findings)
            except Exception as e:
                logger.warning(f"AI posture assessment failed: {e}")

        # Quick rule-based checks (that don't need AI)
        rule_findings = self._rule_based_checks(ctx)
        findings.extend(rule_findings)

        return findings

    def _sample_security_files(self, files: list[Path]) -> list[dict[str, str]]:
        """Collect relevant security-related file samples."""
        import fnmatch

        samples = []
        for file_path in files[:200]:  # Limit scan scope
            rel = str(file_path)
            for pattern in _SECURITY_RELEVANT_PATTERNS:
                if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(file_path.name, pattern.split("/")[-1]):
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()[:_MAX_SAMPLE_SIZE]
                    except Exception:
                        continue
                    samples.append({
                        "file_path": rel,
                        "language": file_path.suffix.lstrip("."),
                        "content": content,
                    })
                    break
            if len(samples) >= _MAX_SAMPLE_FILES:
                break

        return samples

    def _summarize_context(self, ctx: ScanContext) -> str:
        """Build a summary of the project context for the AI."""
        parts = []
        for eco, comps in ctx.dependencies.items():
            parts.append(f"- {eco}: {len(comps)} dependencies")
        return "\n".join(parts) if parts else "No dependencies detected"

    async def _ai_assessment(
        self, ctx: ScanContext, samples: list[dict[str, str]],
        total_files: int, dep_count: int, pre_summary: str,
    ) -> list[Finding]:
        """Run AI posture assessment."""
        template = get_template("posture")

        # Build code samples text
        samples_text = ""
        for s in samples:
            samples_text += f"### {s['file_path']}\n```{s['language']}\n{s['content']}\n```\n\n"
        if not samples_text:
            samples_text = "No security-relevant files sampled."

        # Count transitive deps
        transitive = sum(1 for comps in ctx.dependencies.values() for c in comps if not c.is_direct)

        system, user = template.render(
            project_name=ctx.project_name or "unknown",
            languages=", ".join(ctx.dependencies.keys()) if ctx.dependencies else "unknown",
            total_files=total_files,
            dep_count=dep_count,
            transitive_count=transitive,
            pre_findings=pre_summary,
            code_samples=samples_text or "No code samples available",
        )

        response = await ctx.engine.infer_from_messages(  # type: ignore[union-attr]
            system_prompt=system,
            user_prompt=user,
            task_type="posture",
        )

        data = parse_ai_response(response.text)

        findings = []
        overall_score = float(data.get("overall_score", 0))
        overall_grade = data.get("overall_grade", "C")

        # Create a main posture finding
        findings.append(Finding(
            detector=self.name,
            category=self.category,
            severity=self._grade_to_severity(overall_grade),
            title=f"Security Posture: Grade {overall_grade} (Score: {overall_score}/100)",
            description=f"Overall security posture assessment score: {overall_score}/100",
            recommendation="Review detailed dimension scores below and address the top risks.",
            ai_confidence=0.85,
            ai_rationale=json.dumps(data, ensure_ascii=False),
            metadata={
                "overall_score": overall_score,
                "overall_grade": overall_grade,
                "dimensions": data.get("dimensions", []),
                "top_risks": data.get("top_risks", []),
                "action_items": data.get("action_items", []),
            },
        ))

        # Create findings for top risks
        for risk in data.get("top_risks", []):
            if not isinstance(risk, dict):
                continue
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.from_string(risk.get("severity", "high")),
                title=f"Top Risk: {risk.get('risk', 'Unknown risk')}",
                description=f"Likelihood: {risk.get('likelihood', '?')}, Impact: {risk.get('impact', '?')}",
                recommendation=risk.get("mitigation", "Review and mitigate this risk."),
                ai_confidence=0.8,
                metadata={"risk": risk},
            ))

        return findings

    def _rule_based_checks(self, ctx: ScanContext) -> list[Finding]:
        """Simple rule-based checks that don't need AI."""
        findings = []

        # Check for .env files committed
        env_files = [f for f in ctx.files if f.name in (".env", ".env.local", ".env.production")]
        for env_file in env_files:
            try:
                with open(env_file) as f:
                    content = f.read()
                    if any(kw in content.lower() for kw in ("secret", "password", "token", "api_key")):
                        findings.append(Finding(
                            detector=self.name,
                            category=self.category,
                            severity=Severity.HIGH,
                            title=f"Potential secrets in {env_file.name}",
                            description=f"Environment file {env_file} may contain sensitive credentials. Ensure it is not committed to version control.",
                            file_path=str(env_file),
                            recommendation="Add to .gitignore and use a secrets manager.",
                        ))
            except Exception:
                pass

        # Check for missing .gitignore
        if not any(f.name == ".gitignore" for f in ctx.files):
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.LOW,
                title="No .gitignore found",
                description="Project does not have a .gitignore file, which may lead to accidental exposure of sensitive files.",
                recommendation="Add a .gitignore file appropriate for your project type.",
            ))

        # Check CI/CD configurations
        ci_files = [f for f in ctx.files if "github/workflows" in str(f) or "gitlab-ci" in str(f)]
        if not ci_files:
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                severity=Severity.LOW,
                title="No CI/CD pipeline configuration detected",
                description="CI/CD pipelines help automate security testing and ensure consistent builds.",
                recommendation="Set up CI/CD with automated security scanning.",
            ))

        return findings

    @staticmethod
    def _grade_to_severity(grade: str) -> Severity:
        """Map letter grade to severity."""
        return {
            "A": Severity.INFO,
            "B": Severity.LOW,
            "C": Severity.MEDIUM,
            "D": Severity.HIGH,
            "F": Severity.CRITICAL,
        }.get(grade.upper(), Severity.MEDIUM)
