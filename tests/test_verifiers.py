import base64
import hmac

import pytest

from webhookdock import (
    GitHubVerifier,
    HMACVerifier,
    InvalidSignatureError,
    MissingSignatureError,
    TimestampOutOfToleranceError,
    VerificationError,
    WebhookDockError,
)

SECRET = "test-secret"
BODY = b'{"id": "evt_1", "type": "invoice.paid"}'
NOW = 1_700_000_000


def sign(payload: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), payload, "sha256").hexdigest()


def timestamped_verifier(tolerance: float | None = 300) -> HMACVerifier:
    return HMACVerifier(
        SECRET,
        header="X-Signature",
        timestamp_header="X-Timestamp",
        tolerance=tolerance,
        clock=lambda: NOW,
    )


def timestamped_headers(timestamp: int) -> dict[str, str]:
    signature = sign(f"{timestamp}.".encode() + BODY)
    return {"X-Signature": signature, "X-Timestamp": str(timestamp)}


def test_accepts_valid_signature() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    verifier.verify(BODY, {"X-Signature": sign(BODY)})


def test_accepts_bytes_secret() -> None:
    verifier = HMACVerifier(SECRET.encode(), header="X-Signature")
    verifier.verify(BODY, {"X-Signature": sign(BODY)})


def test_rejects_wrong_signature() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY, {"X-Signature": sign(BODY, secret="other-secret")})


def test_rejects_modified_body() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY + b" ", {"X-Signature": sign(BODY)})


def test_rejects_missing_header() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    with pytest.raises(MissingSignatureError):
        verifier.verify(BODY, {})


def test_rejects_malformed_signature() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY, {"X-Signature": "not-hex"})


def test_header_lookup_ignores_case() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    verifier.verify(BODY, {"x-signature": sign(BODY)})


def test_hex_signature_may_be_uppercase() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    verifier.verify(BODY, {"X-Signature": sign(BODY).upper()})


def test_strips_prefix() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature", prefix="sha256=")
    verifier.verify(BODY, {"X-Signature": "sha256=" + sign(BODY)})


def test_rejects_signature_without_expected_prefix() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature", prefix="sha256=")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY, {"X-Signature": sign(BODY)})


def test_accepts_base64_signature() -> None:
    digest = hmac.new(SECRET.encode(), BODY, "sha256").digest()
    verifier = HMACVerifier(SECRET, header="X-Signature", encoding="base64")
    verifier.verify(BODY, {"X-Signature": base64.b64encode(digest).decode()})


def test_rejects_malformed_base64_signature() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature", encoding="base64")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY, {"X-Signature": "***"})


def test_supports_other_algorithms() -> None:
    signature = hmac.new(SECRET.encode(), BODY, "sha512").hexdigest()
    verifier = HMACVerifier(SECRET, header="X-Signature", algorithm="sha512")
    verifier.verify(BODY, {"X-Signature": signature})


@pytest.mark.parametrize("secret", ["old-secret", "new-secret"])
def test_accepts_any_configured_secret(secret: str) -> None:
    verifier = HMACVerifier(["old-secret", "new-secret"], header="X-Signature")
    verifier.verify(BODY, {"X-Signature": sign(BODY, secret=secret)})


def test_rejects_secret_that_is_not_configured() -> None:
    verifier = HMACVerifier(["old-secret", "new-secret"], header="X-Signature")
    with pytest.raises(InvalidSignatureError):
        verifier.verify(BODY, {"X-Signature": sign(BODY, secret="third-secret")})


@pytest.mark.parametrize("offset", [0, -300, 300])
def test_accepts_timestamp_within_tolerance(offset: int) -> None:
    timestamped_verifier().verify(BODY, timestamped_headers(NOW + offset))


@pytest.mark.parametrize("offset", [-301, 301])
def test_rejects_timestamp_outside_tolerance(offset: int) -> None:
    with pytest.raises(TimestampOutOfToleranceError):
        timestamped_verifier().verify(BODY, timestamped_headers(NOW + offset))


def test_tolerance_none_disables_the_age_check() -> None:
    timestamped_verifier(tolerance=None).verify(BODY, timestamped_headers(NOW - 86_400))


def test_rejects_changed_timestamp() -> None:
    headers = timestamped_headers(NOW - 86_400)
    headers["X-Timestamp"] = str(NOW)
    with pytest.raises(InvalidSignatureError):
        timestamped_verifier().verify(BODY, headers)


def test_rejects_missing_timestamp_header() -> None:
    headers = timestamped_headers(NOW)
    del headers["X-Timestamp"]
    with pytest.raises(MissingSignatureError):
        timestamped_verifier().verify(BODY, headers)


def test_rejects_non_integer_timestamp() -> None:
    headers = {"X-Signature": sign(b"nan." + BODY), "X-Timestamp": "nan"}
    with pytest.raises(InvalidSignatureError):
        timestamped_verifier().verify(BODY, headers)


def test_custom_signed_payload() -> None:
    verifier = HMACVerifier(
        SECRET,
        header="X-Signature",
        prefix="v0=",
        timestamp_header="X-Timestamp",
        signed_payload=lambda timestamp, body: b"v0:" + timestamp.encode() + b":" + body,
        clock=lambda: NOW,
    )
    signature = sign(f"v0:{NOW}:".encode() + BODY)
    verifier.verify(BODY, {"X-Signature": "v0=" + signature, "X-Timestamp": str(NOW)})


@pytest.mark.parametrize("secrets", ["", [], ["valid", ""]])
def test_requires_non_empty_secrets(secrets: str | list[str]) -> None:
    with pytest.raises(ValueError, match="secret"):
        HMACVerifier(secrets, header="X-Signature")


def test_rejects_unknown_algorithm() -> None:
    with pytest.raises(ValueError, match="algorithm"):
        HMACVerifier(SECRET, header="X-Signature", algorithm="not-a-hash")


def test_verification_errors_share_base_classes() -> None:
    verifier = HMACVerifier(SECRET, header="X-Signature")
    with pytest.raises(VerificationError):
        verifier.verify(BODY, {})
    with pytest.raises(WebhookDockError):
        verifier.verify(BODY, {})


def test_github_verifier_matches_documented_example() -> None:
    # Example values from GitHub's "Validating webhook deliveries" documentation.
    verifier = GitHubVerifier("It's a Secret to Everybody")
    signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    verifier.verify(b"Hello, World!", {"X-Hub-Signature-256": signature})


def test_github_verifier_rejects_wrong_secret() -> None:
    verifier = GitHubVerifier("wrong secret")
    signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    with pytest.raises(InvalidSignatureError):
        verifier.verify(b"Hello, World!", {"X-Hub-Signature-256": signature})
