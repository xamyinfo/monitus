"""SARIF reporter — Static Analysis Results Interchange Format 2.1.0.

Used for CI/CD integration with GitHub, GitLab, Azure DevOps, etc.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .base import BaseReporter
from ..core.models import Finding, ScanResult
from ..core.enums import Severity


class SARIFReporter(BaseReporter):
    """Generate SARIF 2.1.0 reports for CI/CD tool integration."""

    format = "sarif"
    content_type = "application/sarif+json"

    def generate(self, result: ScanResult) -> str:
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Monitus",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/example/monitus",
                            "rules": self._build_rules(result.findings),
                        }
                    },
                    "results": self._build_results(result.findings),
                    "invocations": [
                        {
                            "startTimeUtc": result.started_at.isoformat(),
                            "endTimeUtc": result.completed_at.isoformat(),
                            "executionSuccessful": True,
                        }
                    ],
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def _build_rules(self, findings: list[Finding]) -> list[dict]:
        """Build unique rules from findings."""
        seen_ids: set[str] = set()
        rules = []
        for f in findings:
            rule_id = f.rule_id or f"{f.category}-{f.detector}"
            if rule_id not in seen_ids:
                seen_ids.add(rule_id)
                rules.append({
                    "id": rule_id,
                    "name": f.title or f"{f.detector} finding",
                    "shortDescription": {"text": f.description[:200]},
                    "fullDescription": {"text": f.description},
                    "helpUri": f"https://github.com/example/monitus/rules/{rule_id}",
                    "properties": {
                        "category": f.category,
                        "severity": f.severity.value,
                    },
                })
        return rules

    def _build_results(self, findings: list[Finding]) -> list[dict]:
        """Build SARIF results from findings."""
        results = []
        for f in findings:
            result = {
                "ruleId": f.rule_id or f"{f.category}-{f.detector}",
                "level": self._map_severity(f.severity),
                "message": {
                    "text": f"{f.title}\n\n{f.description}\n\nRecommendation: {f.recommendation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file_path or ""
                            },
                            "region": {
                                "startLine": f.line_start or 1,
                                "endLine": f.line_end or 0,
                            },
                        }
                    }
                ],
                "properties": {
                    "detector": f.detector,
                    "category": f.category,
                    "cve_id": f.cve_id,
                    "cwe_id": f.cwe_id,
                    "cvss_score": f.cvss_score,
                    "ai_confidence": f.ai_confidence,
                },
            }
            results.append(result)
        return results

    @staticmethod
    def _map_severity(severity: Severity) -> str:
        """Map SCG severity to SARIF level."""
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "none",
        }.get(severity, "warning")
