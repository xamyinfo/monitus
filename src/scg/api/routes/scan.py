"""Scan API routes."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query

from ..schemas import (
    ErrorResponse,
    ResponseEnvelope,
    ScanRequest,
    ScanResponse,
    ScanProgress,
)
from ...core.orchestrator import ScanOrchestrator
from ...utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter()

# In-memory scan store (replace with DB in production)
_scans: dict[str, dict] = {}
_scan_results: dict[str, any] = {}


@router.post("/scan", response_model=ResponseEnvelope)
async def trigger_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    """Trigger a new security scan."""
    from ...api.app import get_app_config, get_engine

    cfg = get_app_config()
    engine = get_engine()

    scan_id = str(uuid.uuid4())
    scanner_list = req.scanners if req.scanners else cfg.scan.scanners

    # Validate target path
    target_path = Path(req.target)
    if not target_path.exists():
        raise HTTPException(status_code=400, detail=f"Target path not found: {req.target}")

    # Check for running scans on the same target
    for existing in _scans.values():
        if existing.get("target") == str(target_path.resolve()) and existing.get("status") == "running":
            raise HTTPException(status_code=409, detail=f"A scan is already running on {req.target}")

    # Initialize scan record
    _scans[scan_id] = {
        "scan_id": scan_id,
        "project_name": target_path.name,
        "target": str(target_path.resolve()),
        "status": "pending",
        "risk_score": 0,
        "total_findings": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": None,
    }

    # Override config with request options
    cfg.scan.scanners = scanner_list
    cfg.scan.ai_enabled = req.ai_enabled
    cfg.scan.min_severity = req.min_severity

    # Run scan in background
    background_tasks.add_task(
        _run_scan_background, scan_id, str(target_path.resolve()), scanner_list, cfg, engine
    )

    return ResponseEnvelope(
        data={
            "scan_id": scan_id,
            "status": "pending",
            "message": f"Scan started for {req.target} with scanners: {scanner_list}",
        }
    )


async def _run_scan_background(scan_id: str, target: str, scanner_names: list[str], cfg, engine):
    """Execute scan in background and store results."""
    try:
        _scans[scan_id]["status"] = "running"

        orchestrator = ScanOrchestrator(cfg, engine)
        result = await orchestrator.run_scan(target, scanner_names, scan_id=scan_id)

        # Store result
        _scan_results[scan_id] = result

        # Update scan record
        rec = _scans[scan_id]
        rec["status"] = "completed"
        rec["risk_score"] = result.risk_score
        rec["total_findings"] = result.total_findings
        rec["critical_count"] = result.critical_count
        rec["high_count"] = result.high_count
        rec["medium_count"] = result.medium_count
        rec["low_count"] = result.low_count
        rec["completed_at"] = result.completed_at.isoformat()

        logger.info(f"Background scan {scan_id} completed: {result.total_findings} findings")

    except Exception as e:
        logger.error(f"Background scan {scan_id} failed: {e}")
        _scans[scan_id]["status"] = "failed"
        _scans[scan_id]["error"] = str(e)


@router.get("/scan/{scan_id}", response_model=ResponseEnvelope)
async def get_scan(scan_id: str):
    """Get scan status and results."""
    scan_rec = _scans.get(scan_id)
    if not scan_rec:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    result = _scan_results.get(scan_id)

    data = ScanResponse(
        scan_id=scan_id,
        project_name=scan_rec.get("project_name", ""),
        status=scan_rec.get("status", "unknown"),
        risk_score=scan_rec.get("risk_score", 0),
        total_findings=scan_rec.get("total_findings", 0),
        critical_count=scan_rec.get("critical_count", 0),
        high_count=scan_rec.get("high_count", 0),
        medium_count=scan_rec.get("medium_count", 0),
        low_count=scan_rec.get("low_count", 0),
        started_at=scan_rec.get("started_at", ""),
        completed_at=scan_rec.get("completed_at", ""),
    )

    return ResponseEnvelope(data=data.dict())


@router.get("/scan/{scan_id}/progress", response_model=ResponseEnvelope)
async def get_scan_progress(scan_id: str):
    """Get scan progress."""
    scan_rec = _scans.get(scan_id)
    if not scan_rec:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    status = scan_rec.get("status", "unknown")
    pct = {"pending": 0, "running": 50, "completed": 100, "failed": 100}.get(status, 0)

    return ResponseEnvelope(
        data={
            "scan_id": scan_id,
            "status": status,
            "percent_complete": pct,
            "error": scan_rec.get("error", ""),
        }
    )


@router.get("/scans", response_model=ResponseEnvelope)
async def list_scans(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
) -> list[dict]:
    """List all scans."""
    all_scans = list(_scans.values())
    # Sort by start time descending
    all_scans.sort(key=lambda s: s.get("started_at", ""), reverse=True)

    start = (page - 1) * per_page
    end = start + per_page
    items = all_scans[start:end]

    return ResponseEnvelope(
        data={"items": items},
        meta={"page": page, "per_page": per_page, "total": len(all_scans)},
    )


@router.delete("/scan/{scan_id}", response_model=ResponseEnvelope)
async def delete_scan(scan_id: str):
    """Delete a scan record."""
    if scan_id in _scans:
        del _scans[scan_id]
    if scan_id in _scan_results:
        del _scan_results[scan_id]
    return ResponseEnvelope(data={"deleted": scan_id})


@router.get("/scan/{scan_id}/findings", response_model=ResponseEnvelope)
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = Query(None, description="Filter by severity"),
    category: Optional[str] = Query(None, description="Filter by category"),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
) -> list[dict]:
    """Get findings from a scan."""
    result = _scan_results.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Scan result not found: {scan_id}")

    findings = result.findings

    # Apply filters
    if severity:
        findings = [f for f in findings if f.severity.value == severity]
    if category:
        findings = [f for f in findings if f.category == category]

    # Paginate
    start = (page - 1) * per_page
    end = start + per_page
    items = [f.to_dict() for f in findings[start:end]]

    return ResponseEnvelope(
        data={"items": items},
        meta={"page": page, "per_page": per_page, "total": len(findings)},
    )


@router.get("/dashboard/summary", response_model=ResponseEnvelope)
async def dashboard_summary():
    """Get dashboard summary statistics."""
    total_scans = len(_scans)
    total_findings = sum(
        rec.get("total_findings", 0) for rec in _scans.values()
        if rec.get("status") == "completed"
    )
    open_critical = sum(
        rec.get("critical_count", 0) for rec in _scans.values()
        if rec.get("status") == "completed"
    )
    open_high = sum(
        rec.get("high_count", 0) for rec in _scans.values()
        if rec.get("status") == "completed"
    )

    from ...api.app import get_engine
    engine = get_engine()
    model_status = {
        "loaded": engine.get_info().loaded if engine else False,
        "backend": engine.get_info().backend if engine else "none",
        "model": engine.get_info().name if engine else "",
        "device": engine.get_info().device if engine else "",
    }

    return ResponseEnvelope(
        data={
            "total_scans": total_scans,
            "total_findings": total_findings,
            "open_critical": open_critical,
            "open_high": open_high,
            "model_status": model_status,
        }
    )
