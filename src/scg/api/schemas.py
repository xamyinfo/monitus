"""Pydantic schemas for API request/response models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


# --- Common ---
class ErrorResponse(BaseModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class PaginationMeta(BaseModel):
    page: int
    per_page: int
    total: int


class ResponseEnvelope(BaseModel):
    data: Any | None = None
    error: ErrorResponse | None = None
    meta: dict[str, Any] | None = None


# --- Scan ---
class ScanRequest(BaseModel):
    target: str = Field(".", description="项目路径")
    scanners: Optional[list[str]] = Field(None, description="启用的扫描器")
    ai_enabled: bool = Field(True, description="启用AI分析")
    min_severity: str = Field("low", description="最低严重程度")


class ScanResponse(BaseModel):
    scan_id: str
    project_name: str
    status: str
    risk_score: float
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    started_at: str
    completed_at: Optional[str] = None


class ScanProgress(BaseModel):
    scan_id: str
    status: str
    percent_complete: int = 0
    current_scanner: str = ""


# --- Finding ---
class FindingResponse(BaseModel):
    id: str
    detector: str
    category: str
    severity: str
    title: str
    description: str
    file_path: str = ""
    line_start: int = 0
    cve_id: str = ""
    cvss_score: float = 0.0
    recommendation: str = ""
    ai_confidence: float = 0.0
    status: str = "open"


class FindingUpdate(BaseModel):
    status: Optional[str] = None


# --- SBOM ---
class SBOMResponse(BaseModel):
    id: str
    scan_id: str
    format: str
    component_count: int
    created_at: str


# --- Dashboard ---
class DashboardSummary(BaseModel):
    total_scans: int = 0
    total_findings: int = 0
    open_critical: int = 0
    open_high: int = 0
    risk_trend: list[dict[str, Any]] = Field(default_factory=list)
    model_status: dict[str, Any] = Field(default_factory=dict)


# --- Model ---
class ModelStatus(BaseModel):
    loaded: bool
    backend: str
    model_name: str
    device: str
    params: str


class ModelTestRequest(BaseModel):
    prompt: str = Field(..., description="测试提示词")
    task_type: str = Field("dependency", description="任务类型")


class AnalyzeSnippetRequest(BaseModel):
    code: str = Field(..., description="要分析的代码片段")
    language: str = Field("python", description="编程语言")
    task_type: str = Field("malware", description="分析类型: malware, posture")
