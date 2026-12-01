"""Exceptions raised by webhookdock."""


class WebhookDockError(Exception):
    """Base class for every error raised by webhookdock."""


class VerificationError(WebhookDockError):
    """The request could not be verified as authentic."""


class MissingSignatureError(VerificationError):
    """A header required for verification is absent."""


class InvalidSignatureError(VerificationError):
    """The signature is malformed or does not match the request."""


class TimestampOutOfToleranceError(VerificationError):
    """The signature is valid but the signed timestamp is too old or too far in the future."""
