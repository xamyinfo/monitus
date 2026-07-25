"""Report API routes."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse

from ..schemas import ResponseEnvelope
from ...reporters import get_reporter

router = APIRouter()


@router.get("/report/{scan_id}", response_model=ResponseEnvelope)
async def get_report(scan_id: str):
    """Get report details for a scan."""
    from .routes.scan import _scan_results

    result = _scan_results.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Scan result not found: {scan_id}")

    return ResponseEnvelope(data=result.summary())


@router.get("/report/{scan_id}/export")
async def export_report(
    scan_id: str,
    fmt: str = Query("html", description="Report format: json, html, sarif, markdown"),
):
    """Export a scan report in the specified format."""
    from .routes.scan import _scan_results

    result = _scan_results.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Scan result not found: {scan_id}")

    try:
        reporter = get_reporter(fmt)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    content = reporter.generate(result)

    if fmt == "json":
        from fastapi.responses import JSONResponse
        import json
        return JSONResponse(content=json.loads(content), media_type="application/json")
    elif fmt == "html":
        from fastapi.responses import HTMLResponse
        return HTMLResponse(content=content)
    elif fmt == "sarif":
        from fastapi.responses import Response
        return Response(content=content, media_type="application/sarif+json")
    else:
        return PlainTextResponse(content=content, media_type="text/markdown")


@router.get("/stats", response_model=ResponseEnvelope)
async def get_stats():
    """Get summary statistics across all scans."""
    from .routes.scan import _scans, _scan_results

    completed = [
        r for r in _scan_results.values()
        if hasattr(r, 'total_findings')
    ]

    total_scans = len([s for s in _scans.values() if s.get("status") == "completed"])
    total_findings = sum(r.total_findings for r in completed)
    total_critical = sum(r.critical_count for r in completed)
    total_high = sum(r.high_count for r in completed)

    return ResponseEnvelope(
        data={
            "total_scans": total_scans,
            "total_findings": total_findings,
            "total_critical": total_critical,
            "total_high": total_high,
            "recent_scans": [
                {
                    "scan_id": s["scan_id"],
                    "project_name": s.get("project_name", ""),
                    "risk_score": s.get("risk_score", 0),
                    "status": s.get("status", "unknown"),
                    "completed_at": s.get("completed_at", ""),
                }
                for s in sorted(
                    _scans.values(),
                    key=lambda x: x.get("completed_at", ""),
                    reverse=True,
                )[:10]
            ],
        }
    )
