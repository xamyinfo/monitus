"""Custom exceptions for Monitus."""

class SCGError(Exception):
    """Base exception for all SCG errors."""
    exit_code: int = 1


class ConfigError(SCGError):
    """Configuration-related errors."""
    exit_code = 2


class ModelNotLoadedError(SCGError):
    """Model backend is not initialized."""
    exit_code = 3


class ModelInferenceError(SCGError):
    """Model inference failed."""
    exit_code = 4


class ScanError(SCGError):
    """Scan execution error."""
    exit_code = 5


class ReportError(SCGError):
    """Report generation error."""
    exit_code = 6


class ParseError(SCGError):
    """File/dependency parsing error."""
    exit_code = 7


class NetworkError(SCGError):
    """Network-related error."""
    exit_code = 8


class DatabaseError(SCGError):
    """Database operation error."""
    exit_code = 9


class ValidationError(SCGError):
    """Input validation error."""
    exit_code = 10
