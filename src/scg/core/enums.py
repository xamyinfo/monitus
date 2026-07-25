"""Enumerations for the core domain model."""

from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        try:
            return cls(value.lower())
        except ValueError:
            return cls.INFO

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]


class Language(str, Enum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JAVA = "java"
    GO = "go"
    RUST = "rust"
    CPP = "cpp"
    RUBY = "ruby"
    PHP = "php"
    UNKNOWN = "unknown"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class FindingStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    WONT_FIX = "wont_fix"


class LicenseDecision(str, Enum):
    ALLOWED = "allowed"
    WARNING = "warning"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"


class DetectorCategory(str, Enum):
    VULNERABILITY = "vulnerability"
    LICENSE = "license"
    MALWARE = "malware"
    POSTURE = "posture"
    SBOM = "sbom"


class ReportFormat(str, Enum):
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"
    MARKDOWN = "markdown"


class SBOMFormat(str, Enum):
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


class ModelBackendType(str, Enum):
    CANN = "cann"
    MINDSPORE = "mindspore"
    OPENAI_COMPAT = "openai_compat"
    MOCK = "mock"
