"""Core domain models (dataclasses) for Monitus."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional
from uuid import uuid4

from .enums import (
    DetectorCategory,
    FindingStatus,
    Language,
    LicenseDecision,
    ScanStatus,
    Severity,
)


@dataclass
class Finding:
    """A single security finding from a detector."""

    detector: str
    category: str
    severity: Severity
    title: str
    description: str
    id: str = field(default_factory=lambda: str(uuid4()))
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    code_snippet: str = ""
    cve_id: str = ""
    cwe_id: str = ""
    cvss_score: float = 0.0
    recommendation: str = ""
    references: list[str] = field(default_factory=list)
    ai_confidence: float = 0.0
    ai_rationale: str = ""
    status: FindingStatus = FindingStatus.OPEN
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "detector": self.detector,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "code_snippet": self.code_snippet,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "recommendation": self.recommendation,
            "references": self.references,
            "ai_confidence": self.ai_confidence,
            "ai_rationale": self.ai_rationale,
            "status": self.status.value,
            "metadata": self.metadata,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class Component:
    """A software component/dependency in the supply chain."""

    name: str
    version: str
    ecosystem: str = ""
    purl: str = ""
    licenses: list[str] = field(default_factory=list)
    supplier: str = ""
    checksums: list[dict[str, str]] = field(default_factory=list)
    is_direct: bool = True
    source_file: str = ""

    def to_purl_str(self) -> str:
        if self.purl:
            return self.purl
        eco = self.ecosystem.lower()
        if eco in ("pypi", "pip"):
            return f"pkg:pypi/{self.name}@{self.version}"
        if eco in ("npm",):
            return f"pkg:npm/{self.name}@{self.version}"
        if eco in ("maven",):
            return f"pkg:maven/{self.name}@{self.version}"
        if eco in ("golang", "go"):
            return f"pkg:golang/{self.name}@{self.version}"
        if eco in ("cargo",):
            return f"pkg:cargo/{self.name}@{self.version}"
        return f"pkg:generic/{self.name}@{self.version}"


@dataclass
class SBOM:
    """Software Bill of Materials."""

    spec_version: str = "CycloneDX-1.5"
    format: str = "cyclonedx"
    components: list[Component] = field(default_factory=list)
    id: str = field(default_factory=lambda: str(uuid4()))
    generated_by: str = "Monitus"
    scan_id: str = ""

    def total_components(self) -> int:
        return len(self.components)


@dataclass
class ScanResult:
    """Result of a complete scan operation."""

    scan_id: str
    project_name: str
    project_root: str
    languages: list[Language]
    started_at: datetime
    completed_at: datetime
    total_files: int = 0
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    sbom: Optional[SBOM] = None
    metrics: dict[str, Any] = field(default_factory=dict)
    config_hash: str = ""
    status: ScanStatus = ScanStatus.COMPLETED

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def findings_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts

    @property
    def risk_score(self) -> float:
        """Calculate overall risk score (0-100)."""
        weights = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 10,
            Severity.MEDIUM: 3,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        raw = sum(weights.get(f.severity, 0) for f in self.findings)
        normalized = min(raw / 10.0, 100.0)
        return round(normalized, 1)

    def summary(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "project_name": self.project_name,
            "project_root": self.project_root,
            "languages": [lang.value for lang in self.languages],
            "status": self.status.value,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "total_files": self.total_files,
            "files_scanned": self.files_scanned,
            "findings": {
                "total": self.total_findings,
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "risk_score": self.risk_score,
            "metrics": self.metrics,
        }


@dataclass
class ScanMetrics:
    """Scan execution metrics."""

    duration_seconds: float = 0.0
    files_scanned: int = 0
    files_total: int = 0
    dependencies_parsed: int = 0
    ai_calls: int = 0
    ai_tokens_used: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    errors: int = 0
