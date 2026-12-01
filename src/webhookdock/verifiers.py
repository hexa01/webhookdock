"""Signature verification for incoming webhooks.

Verifiers work on the raw request body, exactly as received. Parsing the body
and serialising it again changes the bytes and makes valid signatures fail.
"""

import base64
import hashlib
import hmac
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Literal, Protocol

from webhookdock.errors import (
    InvalidSignatureError,
    MissingSignatureError,
    TimestampOutOfToleranceError,
)

Secret = str | bytes
SignedPayload = Callable[[str, bytes], bytes]


class Verifier(Protocol):
    """Anything that can decide whether a webhook request is authentic."""

    def verify(self, body: bytes, headers: Mapping[str, str]) -> None:
        """Return normally if the request is authentic, raise VerificationError if not."""
        ...


def get_header(headers: Mapping[str, str], name: str) -> str | None:
    """Look up a header by name, ignoring case."""
    value = headers.get(name)
    if value is not None:
        return value
    lowered = name.lower()
    for key, candidate in headers.items():
        if key.lower() == lowered:
            return candidate
    return None


def timestamp_dot_body(timestamp: str, body: bytes) -> bytes:
    """Build the default signed payload: ``<timestamp>.<body>``."""
    return timestamp.encode() + b"." + body


def _normalise_secrets(secrets: Secret | Sequence[Secret]) -> tuple[bytes, ...]:
    items: Sequence[Secret] = [secrets] if isinstance(secrets, str | bytes) else secrets
    normalised = tuple(item.encode() if isinstance(item, str) else item for item in items)
    if not normalised or any(not item for item in normalised):
        raise ValueError("at least one non-empty secret is required")
    return normalised


class HMACVerifier:
    """Verify an HMAC signature sent in a request header.

    Args:
        secrets: One signing secret, or several. With several, a signature made
            with any of them is accepted, which allows rotating secrets without
            dropping webhooks.
        header: Name of the header that carries the signature.
        algorithm: Hash algorithm name understood by ``hashlib``.
        encoding: How the signature is encoded in the header.
        prefix: Text that precedes the signature in the header, such as ``sha256=``.
        timestamp_header: Name of a header carrying a Unix timestamp in seconds.
            When set, the timestamp is part of the signed payload and is checked
            against ``tolerance``, which protects against replayed requests.
        signed_payload: Builds the bytes that were signed from the timestamp and
            the body. Used only when ``timestamp_header`` is set.
        tolerance: Maximum allowed difference in seconds between the timestamp
            and the current time. ``None`` disables the check.
        clock: Returns the current Unix time. Replaceable for testing.
    """

    def __init__(
        self,
        secrets: Secret | Sequence[Secret],
        *,
        header: str,
        algorithm: str = "sha256",
        encoding: Literal["hex", "base64"] = "hex",
        prefix: str = "",
        timestamp_header: str | None = None,
        signed_payload: SignedPayload = timestamp_dot_body,
        tolerance: float | None = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if algorithm not in hashlib.algorithms_available:
            raise ValueError(f"unknown hash algorithm: {algorithm!r}")
        if encoding not in ("hex", "base64"):
            raise ValueError(f"unknown signature encoding: {encoding!r}")
        self._secrets = _normalise_secrets(secrets)
        self._header = header
        self._algorithm = algorithm
        self._encoding = encoding
        self._prefix = prefix
        self._timestamp_header = timestamp_header
        self._signed_payload = signed_payload
        self._tolerance = tolerance
        self._clock = clock

    def verify(self, body: bytes, headers: Mapping[str, str]) -> None:
        received = self._read_signature(headers)

        timestamp: int | None = None
        payload = body
        if self._timestamp_header is not None:
            raw_timestamp = get_header(headers, self._timestamp_header)
            if raw_timestamp is None:
                raise MissingSignatureError(f"missing header: {self._timestamp_header}")
            try:
                timestamp = int(raw_timestamp)
            except ValueError as exc:
                raise InvalidSignatureError("timestamp is not an integer") from exc
            payload = self._signed_payload(raw_timestamp, body)

        # Check every secret without stopping early, so timing does not reveal
        # which one matched.
        matched = False
        for secret in self._secrets:
            expected = hmac.new(secret, payload, self._algorithm).digest()
            matched |= hmac.compare_digest(expected, received)
        if not matched:
            raise InvalidSignatureError("signature does not match")

        # The timestamp is only trustworthy once the signature covering it is verified.
        if timestamp is not None and self._tolerance is not None:
            if abs(self._clock() - timestamp) > self._tolerance:
                raise TimestampOutOfToleranceError("timestamp is outside the allowed tolerance")

    def _read_signature(self, headers: Mapping[str, str]) -> bytes:
        value = get_header(headers, self._header)
        if value is None:
            raise MissingSignatureError(f"missing header: {self._header}")
        if not value.startswith(self._prefix):
            raise InvalidSignatureError(f"signature does not start with {self._prefix!r}")
        encoded = value[len(self._prefix) :]
        try:
            if self._encoding == "hex":
                return bytes.fromhex(encoded)
            return base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise InvalidSignatureError(f"signature is not valid {self._encoding}") from exc


class GitHubVerifier(HMACVerifier):
    """Verify GitHub webhooks, signed in the ``X-Hub-Signature-256`` header."""

    def __init__(self, secrets: Secret | Sequence[Secret]) -> None:
        super().__init__(secrets, header="X-Hub-Signature-256", prefix="sha256=")
