"""JSON report reporter."""

from __future__ import annotations

import json

from .base import BaseReporter
from ..core.models import ScanResult


class JSONReporter(BaseReporter):
    """Generate reports in JSON format."""

    format = "json"
    content_type = "application/json"

    def generate(self, result: ScanResult) -> str:
        data = {
            "scan_id": result.scan_id,
            "project_name": result.project_name,
            "project_root": result.project_root,
            "languages": [lang.value for lang in result.languages],
            "status": result.status.value,
            "started_at": result.started_at.isoformat(),
            "completed_at": result.completed_at.isoformat(),
            "summary": {
                "total_files": result.total_files,
                "files_scanned": result.files_scanned,
                "total_findings": result.total_findings,
                "critical": result.critical_count,
                "high": result.high_count,
                "medium": result.medium_count,
                "low": result.low_count,
                "risk_score": result.risk_score,
            },
            "findings_by_category": result.findings_by_category,
            "findings": [f.to_dict() for f in result.findings],
            "sbom": None,
            "metrics": result.metrics,
        }

        if result.sbom:
            from ..scanners.sbom import SBOMScanner
            if result.sbom.format == "spdx":
                data["sbom"] = SBOMScanner().export_spdx(result.sbom)  # type: ignore[abstract]
            else:
                data["sbom"] = SBOMScanner().export_cyclonedx(result.sbom)  # type: ignore[abstract]

        return json.dumps(data, indent=2, ensure_ascii=False)
