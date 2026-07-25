"""Huawei CANN (Ascend) inference backend.

Uses PyTorch with torch_npu extension to run Qwen models on Ascend NPU.

Requirements:
    - Ascend NPU driver and firmware
    - CANN toolkit (Ascend-cann-toolkit)
    - torch, torch-npu, transformers, accelerate
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from ..utils.logger import get_logger
from .engine import InferenceEngine, InferenceRequest, InferenceResponse, ModelInfo

logger = get_logger(__name__)


class CANNEngine(InferenceEngine):
    """Huawei CANN backend for Ascend NPU.

    Uses PyTorch + torch_npu to run the fine-tuned Qwen model.
    If torch_npu is not available, falls back with an informative error.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self._model: Any = None
        self._tokenizer: Any = None
        self._device_id: int = 0
        self._torch_npu_available: bool = False

    @property
    def backend_name(self) -> str:
        return "cann"

    async def initialize(self, model_path: str, **kwargs: Any) -> None:
        """Load the Qwen model onto the Ascend NPU.

        Args:
            model_path: Path to the fine-tuned Qwen model checkpoint.
            **kwargs: Extra options (device_id, dtype, etc.).
        """
        self._device_id = kwargs.get("device_id", self.config.get("cann_device_id", 0))

        try:
            import torch
            import torch_npu  # noqa: F401 — registers npu device
            from transformers import AutoModelForCausalLM, AutoTokenizer

            self._torch_npu_available = True
            device = torch.npu

            logger.info(f"Loading model from {model_path} on NPU device {self._device_id}")

            self._tokenizer = await asyncio.to_thread(
                AutoTokenizer.from_pretrained,
                model_path,
                trust_remote_code=True,
            )

            self._model = await asyncio.to_thread(
                AutoModelForCausalLM.from_pretrained,
                model_path,
                torch_dtype=torch.float16,
                device_map=f"npu:{self._device_id}",
                trust_remote_code=True,
            )

            self._model_info = ModelInfo(
                name=f"Qwen SupplyChain ({model_path})",
                backend="cann",
                max_context_length=getattr(self._model.config, "max_position_embeddings", 8192),
                parameters=self._estimate_params(),
                device=f"Ascend NPU device {self._device_id}",
                loaded=True,
            )
            logger.info("Model loaded successfully on NPU")

        except ImportError as e:
            logger.warning(f"torch_npu not available: {e}. CANN backend requires Ascend NPU toolkit.")
            logger.warning("Install with: pip install torch-npu")
            self._model_info.loaded = False
            raise RuntimeError(
                "CANN backend requires torch_npu. "
                "Ensure Ascend NPU driver and CANN toolkit are installed. "
                "Use 'mock' backend for testing without NPU."
            ) from e

    async def infer(self, request: InferenceRequest) -> InferenceResponse:
        if not self._model_info.loaded or self._model is None:
            raise RuntimeError("Model not loaded. Call initialize() first.")

        start = time.monotonic()
        try:
            result = await asyncio.to_thread(self._sync_infer, request)
        except Exception as e:
            logger.error(f"Inference failed: {e}")
            raise

        elapsed = (time.monotonic() - start) * 1000.0
        result.latency_ms = round(elapsed, 2)
        return result

    def _sync_infer(self, request: InferenceRequest) -> InferenceResponse:
        """Synchronous inference on NPU (runs in thread pool)."""
        import torch

        # Build messages in Qwen chat format
        messages = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.prompt})

        # Apply chat template
        text = self._tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
        )

        inputs = self._tokenizer(text, return_tensors="pt")
        # Move to NPU
        inputs = {k: v.npu() for k, v in inputs.items()}

        with torch.no_grad():
            outputs = self._model.generate(
                **inputs,
                max_new_tokens=request.max_tokens,
                temperature=request.temperature,
                top_p=request.top_p,
                top_k=request.top_k,
                do_sample=request.temperature > 0,
                pad_token_id=self._tokenizer.eos_token_id,
            )

        generated = self._tokenizer.decode(
            outputs[0][inputs["input_ids"].shape[1]:],
            skip_special_tokens=True,
        )

        return InferenceResponse(
            text=generated.strip(),
            tokens_used=int(outputs.shape[1]),
            tokens_prompt=int(inputs["input_ids"].shape[1]),
            tokens_completion=int(outputs.shape[1] - inputs["input_ids"].shape[1]),
            finish_reason="stop",
            model_name=self._model_info.name,
        )

    async def infer_batch(self, requests: list[InferenceRequest]) -> list[InferenceResponse]:
        """Batch inference: process sequentially on single NPU for now."""
        # TODO: implement true batch inference when model supports it
        return [await self.infer(r) for r in requests]

    async def health_check(self) -> bool:
        """Check if the model is responsive."""
        if not self._model_info.loaded:
            return False
        try:
            resp = await self.infer(InferenceRequest(prompt="Hello", max_tokens=5))
            return bool(resp.text)
        except Exception:
            return False

    async def shutdown(self) -> None:
        """Release NPU resources."""
        if self._model is not None:
            import torch

            del self._model
            del self._tokenizer
            self._model = None
            self._tokenizer = None
            if self._torch_npu_available:
                torch.npu.empty_cache()
        self._model_info.loaded = False
        logger.info("CANN backend shutdown complete")

    def _estimate_params(self) -> str:
        if self._model is None:
            return "unknown"
        try:
            total = sum(p.numel() for p in self._model.parameters())
            if total >= 1e9:
                return f"{total / 1e9:.1f}B"
            return f"{total / 1e6:.0f}M"
        except Exception:
            return "unknown"
