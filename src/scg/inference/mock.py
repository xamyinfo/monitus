"""Mock inference backend for testing without NPU hardware."""

from __future__ import annotations

import asyncio
import json
import os
import random
import time
from typing import Any, Optional

from .engine import InferenceEngine, InferenceRequest, InferenceResponse, ModelInfo


class MockEngine(InferenceEngine):
    """Mock backend that returns canned or generated responses.

    Useful for development, CI testing, and demo purposes.
    Responses can be loaded from a JSON fixture file.

    Environment variables:
        SCG_MOCK_RESPONSES: Path to a JSON file of canned responses keyed by task type.
        SCG_MOCK_LATENCY_MS: Simulated latency in ms (default: 50).
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self._responses: dict[str, Any] = {}
        self._latency_ms: float = 50.0

    @property
    def backend_name(self) -> str:
        return "mock"

    async def initialize(self, model_path: str = "", **kwargs: Any) -> None:
        self._latency_ms = float(os.getenv("SCG_MOCK_LATENCY_MS", "50"))

        # Load canned responses from fixture file
        fixture_path = os.getenv("SCG_MOCK_RESPONSES", model_path)
        if fixture_path and os.path.isfile(fixture_path):
            with open(fixture_path) as f:
                self._responses = json.load(f)

        self._model_info = ModelInfo(
            name="Mock Qwen SupplyChain Model v1.0",
            backend="mock",
            max_context_length=8192,
            parameters="7B",
            device="Mock Device",
            loaded=True,
        )

        # Simulate loading time
        await asyncio.sleep(0.1)

    async def infer(self, request: InferenceRequest) -> InferenceResponse:
        start = time.monotonic()

        # Try to match canned response by task type
        task_type = request.metadata.get("task_type", "unknown")
        response_text = self._responses.get(task_type, None)

        if response_text is None:
            # Generate a generic mock response
            response_text = self._generate_mock_response(request)

        # Simulate NPU latency
        await asyncio.sleep(self._latency_ms / 1000.0)

        elapsed = (time.monotonic() - start) * 1000.0

        return InferenceResponse(
            text=self._ensure_json(response_text),
            tokens_used=len(request.prompt.split()) + len(response_text.split()),
            tokens_prompt=len(request.prompt.split()),
            tokens_completion=len(response_text.split()),
            finish_reason="stop",
            latency_ms=round(elapsed, 2),
            model_name=self._model_info.name,
        )

    async def health_check(self) -> bool:
        return self._model_info.loaded

    async def shutdown(self) -> None:
        self._responses.clear()
        self._model_info.loaded = False

    # --- helpers ---

    def _generate_mock_response(self, request: InferenceRequest) -> str:
        """Generate a plausible-looking mock security analysis response."""
        task = request.metadata.get("task_type", "scan")

        responses: dict[str, dict] = {
            "dependency": {
                "findings": [
                    {
                        "package_name": "requests",
                        "package_version": "2.28.0",
                        "cve_id": "CVE-2023-32681",
                        "severity": "medium",
                        "cvss_score": 6.1,
                        "description": "Requests 2.28.0 has a proxy bypass vulnerability via redirects",
                        "fixed_version": "2.31.0",
                        "remediation": "Upgrade requests to >= 2.31.0",
                        "confidence": 0.95,
                    },
                    {
                        "package_name": "pyyaml",
                        "package_version": "5.3.1",
                        "cve_id": "CVE-2020-14343",
                        "severity": "critical",
                        "cvss_score": 9.8,
                        "description": "PyYAML 5.3.1 vulnerable to arbitrary code execution via FullLoader",
                        "fixed_version": "5.4",
                        "remediation": "Upgrade pyyaml to >= 5.4 or use SafeLoader",
                        "confidence": 0.98,
                    },
                ]
            },
            "license": {
                "findings": [
                    {
                        "package_name": "some-gpl-lib",
                        "license": "GPL-3.0",
                        "risk_level": "high",
                        "issue_type": "copyleft_conflict",
                        "description": "GPL-3.0 may require project source disclosure",
                        "recommendation": "Replace with MIT/Apache-2.0 alternative or seek legal review",
                    }
                ],
                "overall_compliance_score": 85.0,
            },
            "malware": {
                "verdict": "benign",
                "confidence": 0.92,
                "indicators": [],
                "false_positive_risk": 0.05,
                "recommendation": "No malicious indicators detected.",
            },
            "posture": {
                "overall_score": 72.5,
                "overall_grade": "B",
                "dimensions": [
                    {"name": "dependency_health", "score": 65.0, "grade": "C"},
                    {"name": "security_practices", "score": 80.0, "grade": "B"},
                ],
            },
            "sbom": {
                "enriched_components": [],
                "completeness_before": 60.0,
                "completeness_after": 85.0,
            },
        }

        data = responses.get(task, {"analysis": "Clean. No issues found.", "confidence": 0.85})
        return json.dumps(data, ensure_ascii=False)

    @staticmethod
    def _ensure_json(text: str) -> str:
        """Ensure the response is valid JSON."""
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            return json.dumps({"raw_analysis": text})
