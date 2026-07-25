"""Configuration loader and management for Monitus."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from .enums import ModelBackendType, ReportFormat
from .exceptions import ConfigError


@dataclass
class ModelConfig:
    backend: str = "mock"
    model_path: str = ""
    max_tokens: int = 2048
    temperature: float = 0.1
    top_p: float = 0.9
    top_k: int = 40
    cann_device_id: int = 0
    mindspore_device_id: int = 0
    mindspore_device_target: str = "Ascend"
    max_batch_size: int = 8
    max_concurrent_requests: int = 4


@dataclass
class ScanConfig:
    scanners: list[str] = field(default_factory=lambda: ["dependency", "license", "sbom", "malware", "posture"])
    min_severity: str = "low"
    exclude_patterns: list[str] = field(default_factory=list)
    max_file_size: int = 1_048_576
    ai_enabled: bool = True


@dataclass
class LicenseConfig:
    allowed_licenses: list[str] = field(default_factory=list)
    warning_licenses: list[str] = field(default_factory=list)
    blocked_licenses: list[str] = field(default_factory=list)


@dataclass
class SBOMConfig:
    default_format: str = "cyclonedx"
    include_dev_dependencies: bool = True
    signing_key: str = ""


@dataclass
class MalwareConfig:
    max_ai_files: int = 100
    suspicious_extensions: list[str] = field(default_factory=list)


@dataclass
class PostureConfig:
    dimensions: list[str] = field(default_factory=lambda: [
        "dependency_health", "maintainer_trust", "update_frequency",
        "code_quality", "security_practices", "known_incidents",
    ])


@dataclass
class ReportConfig:
    format: str = "html"
    output_dir: str = "./scg-reports"
    keep: int = 50


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    auth_required: bool = False
    jwt_secret: str = ""
    cors_origins: list[str] = field(default_factory=lambda: ["*"])


@dataclass
class DatabaseConfig:
    url: str = "sqlite+aiosqlite:///./scg.db"


@dataclass
class LoggingConfig:
    level: str = "INFO"
    format: str = "text"
    file: str = ""


@dataclass
class AppConfig:
    """Complete application configuration."""
    model: ModelConfig = field(default_factory=ModelConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    license: LicenseConfig = field(default_factory=LicenseConfig)
    sbom: SBOMConfig = field(default_factory=SBOMConfig)
    malware: MalwareConfig = field(default_factory=MalwareConfig)
    posture: PostureConfig = field(default_factory=PostureConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    @classmethod
    def from_file(cls, path: str | Path) -> "AppConfig":
        """Load configuration from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise ConfigError(f"Config file not found: {path}")

        with open(path) as f:
            raw = yaml.safe_load(f) or {}

        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AppConfig":
        """Build config from a dictionary, merging env vars."""
        return cls(
            model=cls._load_model(raw.get("model", {}), raw.get("model_path", "")),
            scan=cls._load_scan(raw.get("scan", {})),
            license=cls._load_license(raw.get("license", {})),
            sbom=cls._load_sbom(raw.get("sbom", {})),
            malware=cls._load_malware(raw.get("malware", {})),
            posture=cls._load_posture(raw.get("posture", {})),
            report=cls._load_report(raw.get("report", {})),
            server=cls._load_server(raw.get("server", {})),
            database=cls._load_database(raw.get("database", {})),
            logging=cls._load_logging(raw.get("logging", {})),
        )

    @classmethod
    def defaults(cls) -> "AppConfig":
        """Return default configuration."""
        return cls()

    # --- Private loaders ---

    @staticmethod
    def _load_model(raw: dict, model_path: str = "") -> ModelConfig:
        return ModelConfig(
            backend=os.getenv("SCG_MODEL_BACKEND", raw.get("backend", "mock")),
            model_path=os.getenv("SCG_MODEL_PATH", raw.get("model_path", model_path)),
            max_tokens=int(os.getenv("SCG_MODEL_MAX_TOKENS", raw.get("params", {}).get("max_tokens", 2048))),
            temperature=float(os.getenv("SCG_MODEL_TEMPERATURE", raw.get("params", {}).get("temperature", 0.1))),
            top_p=float(raw.get("params", {}).get("top_p", 0.9)),
            top_k=int(raw.get("params", {}).get("top_k", 40)),
            cann_device_id=int(os.getenv("SCG_CANN_DEVICE_ID", raw.get("cann", {}).get("device_id", 0))),
            mindspore_device_id=int(os.getenv("SCG_MINDSPORE_DEVICE_ID", raw.get("mindspore", {}).get("device_id", 0))),
            mindspore_device_target=raw.get("mindspore", {}).get("device_target", "Ascend"),
            max_batch_size=int(raw.get("batch", {}).get("max_batch_size", 8)),
            max_concurrent_requests=int(raw.get("batch", {}).get("max_concurrent_requests", 4)),
        )

    @staticmethod
    def _load_scan(raw: dict) -> ScanConfig:
        return ScanConfig(
            scanners=raw.get("scanners", ["dependency", "license", "sbom", "malware", "posture"]),
            min_severity=raw.get("min_severity", "low"),
            exclude_patterns=raw.get("exclude_patterns", []),
            max_file_size=int(raw.get("max_file_size", 1_048_576)),
            ai_enabled=raw.get("ai_enabled", True),
        )

    @staticmethod
    def _load_license(raw: dict) -> LicenseConfig:
        return LicenseConfig(
            allowed_licenses=raw.get("allowed_licenses", []),
            warning_licenses=raw.get("warning_licenses", []),
            blocked_licenses=raw.get("blocked_licenses", []),
        )

    @staticmethod
    def _load_sbom(raw: dict) -> SBOMConfig:
        return SBOMConfig(
            default_format=raw.get("default_format", "cyclonedx"),
            include_dev_dependencies=raw.get("include_dev_dependencies", True),
            signing_key=raw.get("signing_key", ""),
        )

    @staticmethod
    def _load_malware(raw: dict) -> MalwareConfig:
        return MalwareConfig(
            max_ai_files=int(raw.get("max_ai_files", 100)),
            suspicious_extensions=raw.get("suspicious_extensions", []),
        )

    @staticmethod
    def _load_posture(raw: dict) -> PostureConfig:
        return PostureConfig(
            dimensions=raw.get("dimensions", [
                "dependency_health", "maintainer_trust", "update_frequency",
                "code_quality", "security_practices", "known_incidents",
            ]),
        )

    @staticmethod
    def _load_report(raw: dict) -> ReportConfig:
        return ReportConfig(
            format=raw.get("format", "html"),
            output_dir=os.getenv("SCG_REPORT_DIR", raw.get("output_dir", "./scg-reports")),
            keep=int(raw.get("keep", 50)),
        )

    @staticmethod
    def _load_server(raw: dict) -> ServerConfig:
        return ServerConfig(
            host=os.getenv("SCG_SERVER_HOST", raw.get("host", "127.0.0.1")),
            port=int(os.getenv("SCG_SERVER_PORT", raw.get("port", 8080))),
            auth_required=raw.get("auth_required", False),
            jwt_secret=os.getenv("SCG_SERVER_JWT_SECRET", raw.get("jwt_secret", "")),
            cors_origins=raw.get("cors_origins", ["*"]),
        )

    @staticmethod
    def _load_database(raw: dict) -> DatabaseConfig:
        return DatabaseConfig(
            url=os.getenv("SCG_DATABASE_URL", raw.get("url", "sqlite+aiosqlite:///./scg.db")),
        )

    @staticmethod
    def _load_logging(raw: dict) -> LoggingConfig:
        return LoggingConfig(
            level=os.getenv("SCG_LOG_LEVEL", raw.get("level", "INFO")),
            format=raw.get("format", "text"),
            file=raw.get("file", ""),
        )


def generate_default_config(path: str | Path) -> None:
    """Write a default config file to the given path.

    Returns silently if the target is the same file as the bundled default
    config (the bundled config *is* already a valid default).
    """
    import os
    import shutil
    from pathlib import Path as P

    target = P(path).resolve()

    # Try to find the bundled default config
    bundled = P(__file__).parent.parent.parent.parent / "config.yaml"
    if bundled.exists():
        try:
            is_same = os.path.samefile(str(bundled.resolve()), str(target))
        except (OSError, FileNotFoundError):
            is_same = False

        if is_same:
            # The project's own config.yaml is the default — nothing to do.
            return

        shutil.copy(bundled, target)
    else:
        # Generate minimal config
        config = {
            "model": {"backend": "mock", "model_path": "", "params": {"max_tokens": 2048, "temperature": 0.1}},
            "scan": {"scanners": ["dependency", "license", "sbom", "malware", "posture"], "min_severity": "low"},
        }
        with open(target, "w") as f:
            yaml.safe_dump(config, f, default_flow_style=False, allow_unicode=True)
