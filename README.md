# webhookdock

A framework-independent Python library for reliable webhook ingestion and processing.

> **Status: pre-alpha.** The project is being set up. Nothing below is implemented yet, and the API may change.

## Why

Receiving webhooks reliably takes more than a route that parses JSON. You need to verify signatures against the raw request body, reject duplicates when a provider retries, store events before acknowledging them, and retry your own processing when it fails. webhookdock handles these in one place, without tying you to a web framework or a task queue.

## Planned for v0.1

- Signature verification with built-in and custom verifiers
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
