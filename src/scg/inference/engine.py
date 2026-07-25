"""Abstract model inference backend."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class InferenceRequest:
    """A single inference request to the model."""

    prompt: str
    system_prompt: str = ""
    max_tokens: int = 2048
    temperature: float = 0.1
    top_p: float = 0.9
    top_k: int = 40
    stop_sequences: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class InferenceResponse:
    """Model inference response."""

    text: str
    tokens_used: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    finish_reason: str = "stop"
    latency_ms: float = 0.0
    model_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelInfo:
    """Model metadata."""

    name: str = ""
    backend: str = ""
    max_context_length: int = 0
    parameters: str = ""
    device: str = ""
    loaded: bool = False


class InferenceEngine(ABC):
    """Abstract NPU/GPU inference backend.

    Implementations:
    - CANNEngine: Huawei CANN (Ascend)
    - MindSporeEngine: Huawei MindSpore
    - OpenAICompatEngine: OpenAI-compatible API (vLLM, TGI, etc.)
    - MockEngine: Returns canned responses for testing.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self._model_info = ModelInfo(backend=self.backend_name)

    @property
    @abstractmethod
    def backend_name(self) -> str:
        """Return the backend identifier (cann, mindspore, mock, etc.)."""
        ...

    @abstractmethod
    async def initialize(self, model_path: str, **kwargs: Any) -> None:
        """Load the model and allocate device memory.

        Args:
            model_path: Path to model weights or model identifier.
            **kwargs: Backend-specific initialization options.
        """
        ...

    @abstractmethod
    async def infer(self, request: InferenceRequest) -> InferenceResponse:
        """Run a single inference request.

        Args:
            request: The inference request.

        Returns:
            Model response.
        """
        ...

    async def infer_from_messages(
        self,
        system_prompt: str = "",
        user_prompt: str = "",
        task_type: str = "unknown",
        max_tokens: int = 2048,
    ) -> InferenceResponse:
        """Convenience method for chat-style inference.

        Args:
            system_prompt: System message.
            user_prompt: User message.
            task_type: Task identifier for metadata.
            max_tokens: Maximum tokens to generate.

        Returns:
            Model response.
        """
        return await self.infer(InferenceRequest(
            prompt=user_prompt,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            metadata={"task_type": task_type},
        ))

    async def infer_batch(self, requests: list[InferenceRequest]) -> list[InferenceResponse]:
        """Run batch inference. Override for optimized batching.

        Default implementation runs sequentially.
        """
        return [await self.infer(r) for r in requests]

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if the model is loaded and healthy."""
        ...

    @abstractmethod
    async def shutdown(self) -> None:
        """Release model resources."""
        ...

    def get_info(self) -> ModelInfo:
        """Return current model info."""
        return self._model_info

    def is_available(self) -> bool:
        """Check if backend dependencies are available."""
        return True
