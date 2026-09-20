class OSINTError(Exception):
    """Base exception for platform errors."""


class ValidationError(OSINTError):
    """Raised when input fails validation."""


class ProviderError(OSINTError):
    """Raised when a provider fails in a controlled way."""


class ActiveReconDisabled(OSINTError):
    """Raised when an active capability is requested but disabled."""

