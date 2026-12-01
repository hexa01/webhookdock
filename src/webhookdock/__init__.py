"""webhookdock: framework-independent webhook ingestion and processing."""

from importlib.metadata import version

from webhookdock.errors import (
    InvalidSignatureError,
    MissingSignatureError,
    TimestampOutOfToleranceError,
    VerificationError,
    WebhookDockError,
)
from webhookdock.verifiers import GitHubVerifier, HMACVerifier, Verifier

__version__ = version("webhookdock")

__all__ = [
    "GitHubVerifier",
    "HMACVerifier",
    "InvalidSignatureError",
    "MissingSignatureError",
    "TimestampOutOfToleranceError",
    "VerificationError",
    "Verifier",
    "WebhookDockError",
    "__version__",
]
