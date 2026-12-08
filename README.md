# websession-guard

Write-safe async HTTP session management for cookie- and form-based web systems that do not provide idempotency keys.

`websession-guard` is a small, vendor-neutral Python library built on `httpx`. You supply a `LoginDialect` describing how your target system authenticates and signals session expiry or interactive challenges; `websession-guard` handles single-flight login concurrency, generational cookie isolation, non-replaying writes, circuit breaking, multi-account pooling, and browser-accurate HTML form serialization.

## Core Capabilities

- **Single-flight concurrent login**: Concurrent callers share one in-flight login via `asyncio.Lock` instead of triggering login storms.
- **Generational cookie protection**: Late responses from an expired session generation can never overwrite cookies acquired by a newer login.
- **Write safety (`result_unknown`)**: Read requests (`write=False`) automatically re-login and retry once when a session expires. Write requests (`write=True`) are **never** replayed; mid-write session expiry, 5xx/408/425/429 responses, timeouts, transport errors, oversized payloads, or invalid JSON raise `SessionTransportError(result_unknown=True)` so callers can reconcile state before retrying.
- **Interactive challenge circuit breaker**: Captcha, MFA, or hardware-key challenges trip `integration_blocked=True`, failing subsequent calls fast without hammering the upstream login endpoint until a fresh verification succeeds.
- **Permission failure isolation**: HTTP `403` responses never trigger re-login loops.
- **Multi-account isolated session pool**: `AccountSessionPool` gives each account its own `httpx.AsyncClient` and cookie jar, tracks password changes using only SHA-256 digests, evicts idle sessions (default 12 hours), and supports independent `verify()` probes that replace a pooled entry and lift its circuit breaker.
- **Browser-grade HTML form serialization**: `serialize_form_entries()` extracts successful form controls in document order following HTML / jQuery `serialize()` semantics (checked boxes/radios, single/multi selects, disabled controls, textarea CRLF normalization).

## Installation

Requires Python 3.12+ and `httpx>=0.28,<1`.

```bash
pip install websession-guard
```

## Quick Start

### 1. Implement a `LoginDialect`

```python
import httpx
from websession_guard import LoginDialect, SessionLoginError


class AppLoginDialect:
    def build_login_request(
        self, base_url: str, username: str, password: str
    ) -> httpx.Request:
        return httpx.Request(
            "POST",
            f"{base_url}/auth/login",
            data={"username": username, "password": password},
            headers={
                "Origin": base_url,
                "Referer": f"{base_url}/auth/login",
                "X-Requested-With": "XMLHttpRequest",
                "Cookie": "",
            },
        )

    def check_login_response(self, response: httpx.Response) -> None:
        if response.status_code in {401, 403}:
            raise SessionLoginError("Login rejected", reason="credentials_rejected")
        if response.status_code != 200 or not response.json().get("ok"):
            raise SessionLoginError("Login unavailable", reason="unavailable")

    def is_unauthenticated(self, response: httpx.Response) -> bool:
        return response.status_code == 401 or "login" in response.headers.get("location", "").lower()

    def is_interactive_challenge(self, response: httpx.Response) -> bool:
        text = response.content[:8192].decode("utf-8", errors="ignore").lower()
        return "captcha" in text or "two-factor" in text
```

### 2. Use `SafeWebSession`

```python
import httpx
from websession_guard import SafeWebSession, SessionTransportError

async with httpx.AsyncClient(follow_redirects=False) as client:
    session = SafeWebSession(
        client,
        base_url="https://app.example.test",
        username="operator",
        password="change-me",
        dialect=AppLoginDialect(),
        request_timeout_seconds=15,
    )

    # Read: automatically refreshes expired session and retries once
    items = await session.post_json("/api/items/list", {"page": "1"}, write=False)

    # Write: never replayed automatically
    try:
        receipt = await session.post_json("/api/items/create", {"sku": "ITEM-1"}, write=True)
    except SessionTransportError as exc:
        if exc.integration_blocked:
            # Upstream demanded captcha/MFA; pause automated writes
            raise
        if exc.result_unknown:
            # Check upstream state before deciding whether to resubmit
            raise
        raise
```

### 3. Manage Multiple Accounts with `AccountSessionPool`

```python
import httpx
from websession_guard import AccountSessionPool, SessionCredentials

pool = AccountSessionPool(
    lambda: httpx.AsyncClient(follow_redirects=False, trust_env=False),
    base_url="https://app.example.test",
    dialect=AppLoginDialect(),
    request_timeout_seconds=15,
)

creds = SessionCredentials(username="alice", password="change-me")
outcome = await pool.verify(creds)
if outcome.outcome == "verified":
    user_session = await pool.session(creds)
    await user_session.post_json("/api/profile", {}, write=False)

await pool.aclose()
```

### 4. Serialize an HTML Form Before Mutating Fields

```python
from websession_guard import serialize_form_entries

html = await session.get_text("/orders/edit?id=42")
entries = serialize_form_entries(html, "orderForm")
```

## Development

```bash
uv run pytest
uv run mypy
uv run ruff check .
python3 scripts/check_sanitization.py
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
