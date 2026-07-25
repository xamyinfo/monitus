"""Model management API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..schemas import (
    ResponseEnvelope,
    ModelStatus,
    ModelTestRequest,
    AnalyzeSnippetRequest,
)
from ...inference.engine import InferenceRequest
from ...inference.prompts import get_template, parse_ai_response
from ...utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter()


@router.get("/model/status", response_model=ResponseEnvelope)
async def model_status():
    """Get current model status."""
    from ...api.app import get_engine

    engine = get_engine()
    if engine:
        info = engine.get_info()
        return ResponseEnvelope(
            data={
                "loaded": info.loaded,
                "backend": info.backend,
                "model_name": info.name,
                "device": info.device,
                "params": info.parameters,
                "max_context_length": info.max_context_length,
            }
        )
    return ResponseEnvelope(
        data={
            "loaded": False,
            "backend": "none",
            "model_name": "Not loaded",
            "device": "N/A",
            "params": "N/A",
            "max_context_length": 0,
        }
    )


@router.post("/model/test", response_model=ResponseEnvelope)
async def model_test(req: ModelTestRequest):
    """Test the model with a simple prompt."""
    from ...api.app import get_engine

    engine = get_engine()
    if not engine:
        raise HTTPException(status_code=503, detail="Model engine not available")

    if not engine.get_info().loaded:
        raise HTTPException(status_code=503, detail="Model not loaded")

    try:
        response = await engine.infer(InferenceRequest(
            prompt=req.prompt,
            max_tokens=512,
            metadata={"task_type": req.task_type},
        ))

        return ResponseEnvelope(
            data={
                "response": response.text,
                "tokens_used": response.tokens_used,
                "latency_ms": response.latency_ms,
                "model": response.model_name,
            }
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Inference failed: {e}")


@router.post("/analyze/snippet", response_model=ResponseEnvelope)
async def analyze_snippet(req: AnalyzeSnippetRequest):
    """Analyze a code snippet using AI."""
    from ...api.app import get_engine

    engine = get_engine()
    if not engine:
        raise HTTPException(status_code=503, detail="Model engine not available")

    try:
        template = get_template(req.task_type)

        system, user = template.render(
            language=req.language,
            file_path="<snippet>",
            package_name="unknown",
            package_version="unknown",
            code_snippet=req.code[:8000],
            prefilter_flags="none",
            project_name="snippet-analysis",
            languages=req.language,
            total_files=1,
            dep_count=0,
            transitive_count=0,
            pre_findings="None",
            code_samples=f"```{req.language}\n{req.code[:3000]}\n```",
            allowed_licenses="MIT, Apache-2.0, BSD-3-Clause",
            warning_licenses="GPL-3.0",
            blocked_licenses="",
            dependencies="None",
            advisory_block="",
            ecosystem=req.language,
            components="None",
        )

        response = await engine.infer(InferenceRequest(
            prompt=user,
            system_prompt=system,
            metadata={"task_type": req.task_type},
        ))
        data = parse_ai_response(response.text)

        return ResponseEnvelope(
            data={
                "analysis": data,
                "tokens_used": response.tokens_used,
                "latency_ms": response.latency_ms,
            }
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {e}")


@router.post("/model/reload", response_model=ResponseEnvelope)
async def model_reload():
    """Reload the model engine."""
    from ...api.app import get_app_config, get_engine, _engine, init_engine, create_engine, shutdown_engine

    cfg = get_app_config()
    old_engine = get_engine()

    if old_engine:
        await shutdown_engine(old_engine)

    try:
        # Need to access module-level _engine — this is a bit hacky
        from ... import app as app_module
        new_engine = create_engine(cfg)
        await init_engine(new_engine, cfg)
        app_module._engine = new_engine

        return ResponseEnvelope(
            data={"message": "Model reloaded successfully", "backend": new_engine.backend_name}
        )
    except Exception as e:
        # Restore old engine if possible
        raise HTTPException(status_code=500, detail=f"Model reload failed: {e}")
