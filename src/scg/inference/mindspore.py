"""Huawei MindSpore inference backend.

Uses MindSpore + MindNLP to run Qwen models on Ascend NPU.

Requirements:
    - Ascend NPU driver and firmware
    - CANN toolkit
    - mindspore, mindnlp
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from ..utils.logger import get_logger
from .engine import InferenceEngine, InferenceRequest, InferenceResponse, ModelInfo

logger = get_logger(__name__)


class MindSporeEngine(InferenceEngine):
    """Huawei MindSpore backend for Ascend NPU.

    Uses MindSpore + MindNLP to run the fine-tuned Qwen model.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self._model: Any = None
        self._tokenizer: Any = None
        self._device_id: int = 0
        self._device_target: str = "Ascend"

    @property
    def backend_name(self) -> str:
        return "mindspore"

    async def initialize(self, model_path: str, **kwargs: Any) -> None:
        """Load the Qwen model with MindSpore on Ascend.

        Args:
            model_path: Path to the fine-tuned Qwen model checkpoint.
            **kwargs: Extra options (device_id, device_target, context_mode, etc.).
        """
        self._device_id = kwargs.get("device_id", self.config.get("mindspore_device_id", 0))
        self._device_target = kwargs.get("device_target", self.config.get("mindspore_device_target", "Ascend"))

        try:
            import mindspore as ms
            from mindspore import context

            context.set_context(
                mode=kwargs.get("context_mode", 0),  # 0=Graph, 1=PyTorch
                device_target=self._device_target,
                device_id=self._device_id,
            )

            logger.info(f"MindSpore context set: device={self._device_target}, id={self._device_id}")

            # Load model and tokenizer via MindNLP
            try:
                from mindnlp.transformers import AutoModelForCausalLM, AutoTokenizer
            except ImportError:
                from mindnlp.transformers import AutoModelForCausalLM as _AMCLM, AutoTokenizer as _AT
                logger.warning("MindNLP transformers import path may differ; trying direct import")

            self._tokenizer = await asyncio.to_thread(
                AutoTokenizer.from_pretrained,
                model_path,
                trust_remote_code=True,
            )

            self._model = await asyncio.to_thread(
                AutoModelForCausalLM.from_pretrained,
                model_path,
                ms_dtype=ms.float16,
                trust_remote_code=True,
            )

            self._model_info = ModelInfo(
                name=f"Qwen SupplyChain ({model_path})",
                backend="mindspore",
                max_context_length=getattr(self._model.config, "max_position_embeddings", 8192),
                parameters=self._estimate_params(),
                device=f"Ascend NPU device {self._device_id} (MindSpore)",
                loaded=True,
            )
            logger.info("Model loaded successfully via MindSpore")

        except ImportError as e:
            logger.warning(f"MindSpore not available: {e}")
            self._model_info.loaded = False
            raise RuntimeError(
                "MindSpore backend requires mindspore and mindnlp. "
                "Install with: pip install mindspore mindnlp. "
                "Use 'mock' backend for testing without NPU."
            ) from e

    async def infer(self, request: InferenceRequest) -> InferenceResponse:
        if not self._model_info.loaded or self._model is None:
            raise RuntimeError("Model not loaded. Call initialize() first.")

        start = time.monotonic()
        try:
            result = await asyncio.to_thread(self._sync_infer, request)
        except Exception as e:
            logger.error(f"MindSpore inference failed: {e}")
            raise

        elapsed = (time.monotonic() - start) * 1000.0
        result.latency_ms = round(elapsed, 2)
        return result

    def _sync_infer(self, request: InferenceRequest) -> InferenceResponse:
        """Synchronous MindSpore inference (runs in thread pool)."""
        # Build chat messages
        messages = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.prompt})

        text = self._tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True,
        )

        inputs = self._tokenizer(text, return_tensors="ms")

        outputs = self._model.generate(
            **inputs,
            max_new_tokens=request.max_tokens,
            temperature=request.temperature,
            top_p=request.top_p,
            top_k=request.top_k,
            do_sample=request.temperature > 0,
        )

        input_len = inputs["input_ids"].shape[1]
        generated = self._tokenizer.decode(
            outputs[0][input_len:],
            skip_special_tokens=True,
        )

        return InferenceResponse(
            text=generated.strip(),
            tokens_used=int(outputs.shape[1]),
            tokens_prompt=int(input_len),
            tokens_completion=int(outputs.shape[1] - input_len),
            finish_reason="stop",
            model_name=self._model_info.name,
        )

    async def health_check(self) -> bool:
        if not self._model_info.loaded:
            return False
        try:
            resp = await self.infer(InferenceRequest(prompt="Hello", max_tokens=5))
            return bool(resp.text)
        except Exception:
            return False

    async def shutdown(self) -> None:
        if self._model is not None:
            del self._model
            del self._tokenizer
            self._model = None
            self._tokenizer = None
        self._model_info.loaded = False
        logger.info("MindSpore backend shutdown complete")

    def _estimate_params(self) -> str:
        if self._model is None:
            return "unknown"
        try:
            total = sum(p.numel() for p in self._model.get_parameters())
            if total >= 1e9:
                return f"{total / 1e9:.1f}B"
            return f"{total / 1e6:.0f}M"
        except Exception:
            return "unknown"
