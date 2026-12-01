# webhookdock

A framework-independent Python library for reliable webhook ingestion and processing.

> **Status: pre-alpha.** Only the features listed under "Features" exist so far, the API may change, and the package is not on PyPI yet.

## Why

Receiving webhooks reliably takes more than a route that parses JSON. You need to verify signatures against the raw request body, reject duplicates when a provider retries, store events before acknowledging them, and retry your own processing when it fails. webhookdock handles these in one place, without tying you to a web framework or a task queue.

## Features

### Signature verification

Verifiers check a request against its signature using the raw body bytes, exactly as received. They return normally when the request is authentic and raise `VerificationError` when it is not.

```python
import os

from webhookdock import GitHubVerifier, HMACVerifier, VerificationError

# A provider preset
verifier = GitHubVerifier(os.environ["GITHUB_WEBHOOK_SECRET"])

# Or any provider that signs the body with a shared secret
verifier = HMACVerifier(
    os.environ["WEBHOOK_SECRET"],
    header="X-Signature",
    timestamp_header="X-Timestamp",  # optional: rejects requests older than 5 minutes
)

try:
    verifier.verify(raw_body, headers)
except VerificationError:
    ...  # respond with 401
```

- Hex or base64 signatures, any `hashlib` algorithm, optional prefix such as `sha256=`
- Several secrets at once, so a secret can be rotated without dropping webhooks
- Signed timestamps with a tolerance window, to reject replayed requests
- Constant-time comparison
- Custom verifiers: any object with a `verify(body, headers)` method

## Planned for v0.1

- More verifier presets (Stripe, Standard Webhooks)
- Handler registration with decorators
- Configurable idempotency keys, with duplicate detection that holds under concurrent requests
- Persistent event storage in SQLite, behind an interface other backends can implement
- Inline processing with event lifecycle tracking

Planned after that: an async entry point, Django and FastAPI adapters, a background worker with retries and exponential backoff, and a PostgreSQL backend.

## Design principles

- No runtime dependencies in the core; it uses only the standard library
- No required Django, FastAPI, Pydantic, Redis or Celery
- Fully typed

## Development

Requires Python 3.11+ and [Poetry](https://python-poetry.org/) 2.2+.

```bash
poetry install
poetry run pytest
poetry run mypy
poetry run ruff check .
```

## License

[MIT](LICENSE)
