"""Scan orchestrator — coordinates all scanners and produces results."""

from __future__ import annotations

import asyncio
import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Optional

from .config import AppConfig
from .enums import Language, ScanStatus, Severity
from .models import Finding, ScanMetrics, ScanResult
from ..inference.engine import InferenceEngine
from ..parsers import parse_all_dependencies, get_parsers_for_project
from ..scanners.base import ScanContext
from ..scanners.registry import ScannerRegistry
from ..utils.fs import collect_files, detect_project_type
from ..utils.logger import get_logger

logger = get_logger(__name__)


class ScanOrchestrator:
    """Coordinates the entire scanning lifecycle.

    Responsibilities:
    1. Analyze the project structure and detect project type
    2. Parse dependencies from all applicable ecosystems
    3. Collect relevant source files
    4. Run enabled scanners in parallel
    5. Aggregate and deduplicate results
    6. Compute metrics and risk scores
    """

    def __init__(
        self,
        config: AppConfig,
        engine: Optional[InferenceEngine] = None,
    ):
        self.config = config
        self.engine = engine
        self.registry = ScannerRegistry()

    async def run_scan(
        self,
        target: str,
        scanner_names: Optional[list[str]] = None,
        scan_id: Optional[str] = None,
        project_name: Optional[str] = None,
        progress_callback: Any = None,
    ) -> ScanResult:
        """Run a complete scan against a project.

        Args:
            target: Path to the project root.
            scanner_names: Specific scanners to run (None = all enabled).
            scan_id: Optional scan identifier.
            project_name: Optional project name override.
            progress_callback: Optional async callable(stage_name, detail, percent_done) for progress reporting.

        Returns:
            ScanResult with all findings and metadata.
        """
        import uuid

        scan_id = scan_id or str(uuid.uuid4())
        started_at = datetime.now(timezone.utc)
        start_wall = time.monotonic()

        logger.info(f"Starting scan {scan_id} on {target}")

        # Determine which scanners to run
        if scanner_names is None:
            scanner_names = self.config.scan.scanners
        scanners = self.registry.filter_for_context(scanner_names)

        if not scanners:
            logger.warning("No scanners selected")
            return ScanResult(
                scan_id=scan_id,
                project_name=project_name or target,
                project_root=target,
                languages=[],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                status=ScanStatus.COMPLETED,
            )

        # Phase 1: Project analysis
        detected_langs = detect_project_type(target)
        languages = [Language(l) if l in Language._value2member_map_ else Language.UNKNOWN for l in detected_langs]
        deps = parse_all_dependencies(target)
        files = collect_files(
            target,
            exclude_patterns=self.config.scan.exclude_patterns,
            max_size=self.config.scan.max_file_size,
        )
        project_name = project_name or target.rstrip("/").rsplit("/", 1)[-1]

        logger.info(
            f"Project: {project_name}, languages: {detected_langs}, "
            f"dependencies: {sum(len(v) for v in deps.values())}, files: {len(files)}"
        )

        # Build scan context
        ctx = ScanContext(
            project_path=target,
            project_name=project_name,
            files=files,
            dependencies=deps,
            config=vars(self.config.scan) | {
                "allowed_licenses": self.config.license.allowed_licenses,
                "warning_licenses": self.config.license.warning_licenses,
                "blocked_licenses": self.config.license.blocked_licenses,
                "max_ai_files": self.config.malware.max_ai_files,
                "default_format": self.config.sbom.default_format,
            },
            engine=self.engine,
            metadata={"scan_id": scan_id},
        )

        # Phase 2: Run all scanners concurrently
        ai_enabled = self.config.scan.ai_enabled and self.engine is not None
        if not ai_enabled:
            # Disable AI for all scanners
            for s in scanners:
                s.uses_ai = False

        tasks = []
        for scanner in scanners:
            if scanner.can_handle(ctx):
                tasks.append(self._run_scanner(scanner, ctx))

        results_lists: list[list[Finding]] = await asyncio.gather(*tasks, return_exceptions=True)

        # Phase 3: Aggregate and deduplicate
        all_findings: list[Finding] = []
        for result in results_lists:
            if isinstance(result, list):
                all_findings.extend(result)
            elif isinstance(result, Exception):
                logger.error(f"Scanner failed: {result}")

        all_findings = self._deduplicate(all_findings)
        all_findings = self._apply_severity_filter(all_findings)

        # Phase 4: Build result
        completed_at = datetime.now(timezone.utc)
        duration = time.monotonic() - start_wall

        # Compute config hash for tracking
        config_hash = hashlib.sha256(
            str(vars(self.config.scan)).encode()
        ).hexdigest()[:12]

        metrics = ScanMetrics(
            duration_seconds=round(duration, 2),
            files_scanned=len(files),
            files_total=len(files),
            dependencies_parsed=sum(len(v) for v in deps.values()),
            errors=sum(1 for r in results_lists if isinstance(r, Exception)),
        )

        logger.info(
            f"Scan {scan_id} completed: {len(all_findings)} findings, "
            f"{metrics.duration_seconds}s"
        )

        return ScanResult(
            scan_id=scan_id,
            project_name=project_name,
            project_root=target,
            languages=languages,
            started_at=started_at,
            completed_at=completed_at,
            total_files=len(files),
            files_scanned=len(files),
            findings=all_findings,
            metrics=vars(metrics),
            config_hash=config_hash,
            status=ScanStatus.COMPLETED,
        )

    async def _run_scanner(self, scanner: Any, ctx: ScanContext) -> list[Finding]:
        """Run a single scanner with timing."""
        start = time.monotonic()
        name = scanner.name
        try:
            findings = await scanner.scan(ctx)
            elapsed = (time.monotonic() - start) * 1000
            logger.debug(f"Scanner '{name}': {len(findings)} findings in {elapsed:.0f}ms")
            return findings
        except Exception as e:
            logger.error(f"Scanner '{name}' failed: {e}")
            raise

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        """Deduplicate findings by (file_path, line_start, category, title) tuple."""
        seen: set[tuple] = set()
        unique = []
        for f in findings:
            key = (
                f.file_path or "",
                f.line_start,
                f.category,
                f.title[:80],  # First 80 chars of title
            )
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _apply_severity_filter(self, findings: list[Finding]) -> list[Finding]:
        """Filter findings by minimum severity."""
        min_sev = Severity.from_string(self.config.scan.min_severity)
        return [f for f in findings if f.severity.weight >= min_sev.weight]
