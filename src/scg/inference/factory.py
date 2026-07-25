"""Inference engine factory and utilities."""

from __future__ import annotations

from typing import Any, Optional

from ..core.config import AppConfig
from ..core.enums import ModelBackendType
from ..utils.logger import get_logger
from .engine import InferenceEngine

logger = get_logger(__name__)


# Try importing backends — they may fail if dependencies are not installed
_AVAILABLE_BACKENDS: dict[str, type[InferenceEngine]] = {}

try:
    from .cann import CANNEngine
    _AVAILABLE_BACKENDS["cann"] = CANNEngine
except ImportError:
    pass

try:
    from .mindspore import MindSporeEngine
    _AVAILABLE_BACKENDS["mindspore"] = MindSporeEngine
except ImportError:
    pass

# Mock is always available
from .mock import MockEngine
_AVAILABLE_BACKENDS["mock"] = MockEngine


def create_engine(config: AppConfig) -> InferenceEngine:
    """Create the appropriate inference engine based on configuration.

    Args:
        config: Application configuration.

    Returns:
        An InferenceEngine instance.

    Raises:
        ValueError: If the requested backend is not available.
    """
    backend = config.model.backend.lower()

    if backend not in _AVAILABLE_BACKENDS:
        available = ", ".join(_AVAILABLE_BACKENDS.keys())
        raise ValueError(
            f"Model backend '{backend}' is not available. "
            f"Available backends: {available}. "
            f"Install required dependencies or switch to 'mock' for testing."
        )

    engine_cls = _AVAILABLE_BACKENDS[backend]
    return engine_cls(config=vars(config.model))


async def init_engine(
    engine: InferenceEngine,
    config: AppConfig,
) -> None:
    """Initialize the inference engine with model path from config.

    Args:
        engine: The engine instance to initialize.
        config: Application configuration.
    """
    model_path = config.model.model_path
    await engine.initialize(model_path=model_path)


async def shutdown_engine(engine: InferenceEngine) -> None:
    """Gracefully shut down the inference engine."""
    try:
        await engine.shutdown()
    except Exception as e:
        logger.warning(f"Error during engine shutdown: {e}")


def get_available_backends() -> list[str]:
    """Return list of available backend identifiers."""
    return list(_AVAILABLE_BACKENDS.keys())
