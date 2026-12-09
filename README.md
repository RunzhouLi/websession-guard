# websession-guard

[![PyPI version](https://img.shields.io/pypi/v/websession-guard.svg)](https://pypi.org/project/websession-guard/)
[![CI](https://github.com/RunzhouLi/websession-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/RunzhouLi/websession-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/pypi/pyversions/websession-guard.svg)](https://pypi.org/project/websession-guard/)

Write-safe async HTTP session management for legacy cookie- and form-based web systems that do not provide idempotency keys.

---

## What

`websession-guard` is a small, vendor-neutral Python library built on [`httpx`](https://www.python-httpx.org/). It sits between your application logic and an upstream web application that authenticates with session cookies and HTML forms rather than stateless bearer tokens or idempotent REST APIs.

You provide a small `LoginDialect` describing how your target system logs in and signals session expiry or interactive challenges. `websession-guard` takes care of the session lifecycle mechanics that are hard to get right under concurrency:

- Single-flight login serialization
- Generational cookie isolation
- Non-replaying write semantics with explicit `result_unknown` signaling
- Interactive challenge circuit breaking
- Multi-account session pooling with per-account isolation
- Browser-accurate HTML form serialization and multipart uploads

---

## Why

Many operational back-office, ERP, logistics, and internal admin systems expose their full workflows only through cookie-authenticated web endpoints and HTML forms—with no request idempotency keys, no atomic session-refresh tokens, and no structured error contracts.

Automating writes against these systems with a plain HTTP client fails in subtle, expensive ways:

1. **Mid-request session expiry**: A session can expire between a pre-flight check and the actual request, or right as a write hits the server. Blindly re-logging in and retrying a POST can execute the mutation twice.
2. **Concurrent login storms**: When several coroutines notice an expired session at the same time, each one hits the login endpoint in parallel. On systems that allow only one active session per account, concurrent logins invalidate each other in a loop.
3. **Late responses overwriting fresh cookies**: A slow response from an already-expired session generation can arrive *after* a new login succeeds and overwrite the client's cookie jar with stale `Set-Cookie` headers, silently breaking subsequent requests.
4. **Duplicate writes from automatic retries**: Generic HTTP retry middleware treats timeouts, `502`/`503`/`504`, or mid-flight disconnects as safe to replay. Without server-side idempotency keys, replaying a write creates duplicate orders, double inventory adjustments, or corrupted records.
5. **Hammering login endpoints during captcha / MFA challenges**: When the upstream system starts demanding a captcha, two-factor code, or hardware key, automated retries keep slamming the login endpoint, risking account lockouts or IP blocks.

`websession-guard` was distilled from real-world production warehouse automation experience, where concurrent operators and background workers had to perform reliable writes against a cookie- and form-driven web system without duplicating physical inventory movements. All vendor-specific logic stays outside this library in your own `LoginDialect`.

---

## How

### Architecture & Key Mechanisms

#### 1. `LoginDialect` Extension Point
`LoginDialect` is a `typing.Protocol` with four methods that isolate everything specific to your target system:

- `build_login_request(base_url, username, password) -> httpx.Request`
- `check_login_response(response) -> None` (raise `SessionLoginError` with `reason="credentials_rejected" | "interactive_challenge" | "unavailable"`)
- `is_unauthenticated(response) -> bool`
- `is_interactive_challenge(response) -> bool`

#### 2. Single-Flight Concurrent Login
`SafeWebSession` guards authentication behind an `asyncio.Lock` and a monotonic generation counter. When multiple coroutines detect an expired session simultaneously, only one performs the login; the others wait on the lock and share the resulting session (or the same `SessionTransportError` if login fails), preventing login storms.

#### 3. Generational Cookie Protection
Each login increments an internal generation number and clears the session's dedicated `httpx.Cookies` jar before authenticating. Every request captures its generation before sending. When a response arrives, cookies are extracted and synced back to the underlying `httpx.AsyncClient` **only** if the response's generation still matches the current authenticated generation. Late responses from older generations can never poison a newer session.

#### 4. Write Safety (`write=True` Never Replayed) and `result_unknown`
Every `post_json()` and `post_value()` call requires an explicit keyword-only `write: bool` flag:

- **`write=False` (reads)** and **`get_text()`**: If the upstream indicates the session has expired, `SafeWebSession` expires the current generation, re-authenticates once, and retries the request once.
- **`write=True` (writes)**: **Never** replayed automatically. If a write encounters mid-write session expiry, an interactive challenge, `5xx` / `408` / `425` / `429` status codes, transport/timeout errors, oversized responses (default 2 MiB), or invalid JSON, it raises `SessionTransportError(result_unknown=True)`.
- **Permission errors (`403`)**: Treated as authorization failures, never as session expiry—they never trigger re-login loops.

#### 5. Interactive Challenge Circuit Breaker
If a login response or a `post_value()` / `post_json()` response matches `dialect.is_interactive_challenge(response)` (or `check_login_response` raises `SessionLoginError(reason="interactive_challenge")`), the session trips an in-memory circuit breaker (`integration_blocked=True`). All subsequent calls fail fast with `SessionLoginError(reason="interactive_challenge")` without touching the upstream login endpoint, until a fresh session replaces the blocked one (for example via `AccountSessionPool.verify()`).

#### 6. Multi-Account Isolated Session Pool
`AccountSessionPool` manages one `SafeWebSession` per username, each backed by its own `httpx.AsyncClient` and cookie jar so accounts never leak cookies across each other:

- Tracks credential updates using only the SHA-256 digest of the password (plaintext passwords are never compared or logged, and `SessionCredentials` hides `password` from `repr`).
- Includes `SessionCredentials.from_json()` and `SessionCredentials.from_header()` (base64-encoded JSON) for strict boundary validation, raising `CredentialsInvalidError` without echoing input.
- Evicts idle sessions automatically (default: 12 hours, configurable via `idle_seconds`).
- `verify(credentials)` logs in on a fresh client; if verified, it atomically replaces the pooled entry and lifts any tripped circuit breaker for that account.

#### 7. Browser-Grade HTML Form Serialization & Multipart Uploads
Legacy web forms often expect every hidden field, default `<select>` option, and checked checkbox to be submitted back verbatim alongside the one field you want to change.

- `serialize_form_entries(html, form_id)` extracts a form's successful controls in document order following HTML / jQuery `serialize()` semantics: omits disabled and unnamed controls and unsubmitted input types (`submit`, `button`, `image`, `reset`, `file`), includes checkboxes/radios only when `checked` (defaulting to `"on"` when `value` is absent), resolves single- and multi-`<select>` options, and normalizes `<textarea>` line endings to CRLF.
- `MultipartUpload` builds RFC-compliant `multipart/form-data` payloads with browser-style filename/field escaping for file uploads via `post_value(..., upload=...)`.

---

### Installation

Requires Python 3.12+ and `httpx>=0.28,<1`.

```bash
pip install websession-guard
```

---

### Quick Start

#### 1. Implement a `LoginDialect`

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

#### 2. Use `SafeWebSession`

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

    # Read: automatically refreshes an expired session and retries once
    items = await session.post_json("/api/items/list", {"page": "1"}, write=False)

    # Write: never replayed automatically
    receipt = await session.post_json("/api/items/create", {"sku": "ITEM-1"}, write=True)
```

#### 3. Manage Multiple Accounts with `AccountSessionPool`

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

#### 4. Serialize an HTML Form Before Mutating Fields

```python
from websession_guard import serialize_form_entries

html = await session.get_text("/orders/edit?id=42")
entries = serialize_form_entries(html, "orderForm")
if entries is not None:
    updated = [(k, "SHIPPED" if k == "status" else v) for k, v in entries]
    await session.post_json("/orders/save", updated, write=True)
```

---

### Error Handling & Caller Reconciliation

`websession-guard` exposes three exception types:

- `SessionTransportError`: Base runtime error with two boolean flags:
  - `result_unknown`: `True` when a write request may have already been applied upstream and the caller **must not** blindly retry.
  - `integration_blocked`: `True` when the interactive challenge circuit breaker is open.
- `SessionLoginError(SessionTransportError)`: Raised when authentication itself fails before any caller request is sent (`result_unknown=False`). Carries `reason` (`"credentials_rejected" | "interactive_challenge" | "unavailable"`) and optional `upstream_message`.
- `CredentialsInvalidError(ValueError)`: Raised by `SessionCredentials.from_json()` / `from_header()` on malformed input without leaking the input value.

Recommended caller pattern for write operations:

```python
from websession_guard import SessionLoginError, SessionTransportError

try:
    receipt = await session.post_json("/api/items/create", payload, write=True)
except SessionLoginError as exc:
    if exc.reason == "interactive_challenge":
        # Pause automation and alert an operator; call pool.verify() once cleared.
        ...
    elif exc.reason == "credentials_rejected":
        # Invalid credentials; do not retry until updated.
        ...
    else:
        # Upstream login unavailable; safe to retry later (request was never sent).
        ...
except SessionTransportError as exc:
    if exc.integration_blocked:
        # Circuit breaker tripped mid-request.
        # If exc.result_unknown is True, reconcile state before pausing/retrying.
        ...
    elif exc.result_unknown:
        # The write may have succeeded upstream.
        # 1. Query upstream state (write=False) to check whether the mutation took effect.
        # 2. Only resubmit if read-back confirms the change was NOT applied.
        # 3. Otherwise, record the outcome or escalate to a manual exception queue.
        ...
    else:
        # Request was cleanly rejected (e.g. HTTP 400/422) without being applied.
        ...
```

---

### Limitations & Non-Goals

- **No captcha or MFA solving**: `websession-guard` detects interactive challenges via your `LoginDialect` and trips a circuit breaker to protect your account; solving the challenge is out of scope.
- **No server-side idempotency invention**: The library prevents accidental client-side replays and surfaces `result_unknown=True`, but the caller owns read-back reconciliation when an outcome is ambiguous.
- **No JavaScript execution**: `serialize_form_entries()` parses static HTML using Python's standard library `HTMLParser`. Form fields injected dynamically by client-side scripts are not visible.
- **Single-process in-memory state**: Session locks, cookie generations, circuit breakers, and `AccountSessionPool` live in memory within one Python process; cross-process or distributed session coordination is not built in.
- **Same-origin absolute paths only**: Request paths must start with `/` and must not start with `//` (prevents accidental cross-origin cookie leakage). Pass `follow_redirects=False` when constructing `httpx.AsyncClient`.

---

## Development

```bash
uv sync --group dev
uv run ruff check .
uv run mypy
uv run pytest
python3 scripts/check_sanitization.py
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
