from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx

from websession_guard.errors import SessionLoginError, SessionTransportError
from websession_guard.protocols import LoginDialect
from websession_guard.upload import MultipartUpload

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class SafeWebSession:
    """Async cookie/form web session with write safety and generational cookie protection.

    Reads retry once after refreshing an expired session. Writes are never automatically
    replayed: transport errors, 5xx responses, and mid-write session expiries raise
    ``SessionTransportError(result_unknown=True)``. Interactive challenges trip an
    in-memory circuit breaker until a fresh session replaces this one.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        base_url: str,
        username: str,
        password: str,
        dialect: LoginDialect,
        request_timeout_seconds: float,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        default_headers: Mapping[str, str] | None = None,
    ) -> None:
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._dialect = dialect
        self._request_timeout_seconds = request_timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._default_headers: dict[str, str] = (
            dict(default_headers)
            if default_headers is not None
            else {
                "Origin": self._base_url,
                "Referer": f"{self._base_url}/",
                "X-Requested-With": "XMLHttpRequest",
            }
        )
        self._login_lock = asyncio.Lock()
        self._authenticated = False
        self._integration_blocked = False
        self._generation = 0
        self._refresh_from_generation: int | None = None
        self._login_error: SessionTransportError | None = None
        # HTTPX also maintains its own jar, but late responses from an expired
        # session must never replace the cookies obtained by a newer login.
        self._cookies = httpx.Cookies()

    async def post_json(
        self,
        path: str,
        data: Mapping[str, object] | Sequence[tuple[str, str]],
        *,
        write: bool,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        payload = await self.post_value(path, data, write=write, timeout_seconds=timeout_seconds)
        if not isinstance(payload, dict):
            raise SessionTransportError(
                "Upstream returned an invalid response object", result_unknown=write
            )
        return payload

    async def post_value(
        self,
        path: str,
        data: Mapping[str, object] | Sequence[tuple[str, str]],
        *,
        write: bool,
        timeout_seconds: float | None = None,
        upload: MultipartUpload | None = None,
    ) -> Any:
        """POST form or multipart data and decode a JSON value (including bare literals)."""

        self._raise_if_integration_blocked()
        await self._ensure_login()
        self._raise_if_integration_blocked()
        for attempt in range(2):
            generation = self._generation
            response = await self._post(
                path,
                data,
                write=write,
                timeout_seconds=timeout_seconds,
                upload=upload,
            )
            challenge = self._dialect.is_interactive_challenge(response)
            if challenge and generation == self._generation:
                self._expire_session(generation)
                self._integration_blocked = True
                raise SessionTransportError(
                    "Upstream requires interactive authentication",
                    result_unknown=write,
                    integration_blocked=True,
                )
            # A forbidden operation does not imply that the account needs a
            # fresh session. In particular, do not turn permission failures
            # into repeated logins.
            if response.status_code == 403:
                raise SessionTransportError(
                    "Upstream rejected account permission", result_unknown=write
                )
            expired = challenge or self._dialect.is_unauthenticated(response)
            if not expired:
                if generation == self._generation and self._authenticated:
                    self._cookies.extract_cookies(response)
                    self._sync_client_cookies()
                break
            self._expire_session(generation)
            if write:
                raise SessionTransportError(
                    "Session expired during a write request", result_unknown=True
                )
            if attempt == 1:
                raise SessionTransportError(
                    "Upstream rejected the refreshed session", result_unknown=False
                )
            await self._ensure_login(observed_generation=generation)
            self._raise_if_integration_blocked()
        if response.status_code >= 500 or response.status_code in {408, 425, 429}:
            raise SessionTransportError("Request outcome is unavailable", result_unknown=write)
        if response.status_code >= 400:
            raise SessionTransportError("Upstream rejected the request", result_unknown=False)
        body = response.content
        if len(body) > self._max_response_bytes:
            raise SessionTransportError("Response exceeded the safety limit", result_unknown=write)
        try:
            payload: Any = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SessionTransportError(
                "Upstream returned invalid JSON", result_unknown=write
            ) from exc
        return payload

    async def get_text(self, path: str, *, timeout_seconds: float | None = None) -> str:
        """Read an HTML/text page. Never a write, so an expired session is renewed once.

        Pages are not searched for challenge markers: an ordinary page may mention a
        verification code, and a challenge shown instead of the page fails the caller's parsing.
        """

        self._raise_if_integration_blocked()
        await self._ensure_login()
        for attempt in range(2):
            generation = self._generation
            response = await self._send("GET", path, None, write=False, timeout=timeout_seconds)
            if response.status_code == 403:
                raise SessionTransportError(
                    "Upstream rejected account permission", result_unknown=False
                )
            if not self._dialect.is_unauthenticated(response):
                if generation == self._generation and self._authenticated:
                    self._cookies.extract_cookies(response)
                    self._sync_client_cookies()
                break
            self._expire_session(generation)
            if attempt == 1:
                raise SessionTransportError(
                    "Upstream rejected the refreshed session", result_unknown=False
                )
            await self._ensure_login(observed_generation=generation)
        if response.status_code != 200:
            raise SessionTransportError("Upstream page is unavailable", result_unknown=False)
        if len(response.content) > self._max_response_bytes:
            raise SessionTransportError("Response exceeded the safety limit", result_unknown=False)
        return response.text

    async def ensure_login(self) -> None:
        self._raise_if_integration_blocked()
        await self._ensure_login()

    async def _ensure_login(self, *, observed_generation: int | None = None) -> None:
        if self._authenticated:
            return
        if observed_generation is None:
            observed_generation = (
                self._refresh_from_generation
                if self._refresh_from_generation is not None
                else self._generation
            )
        async with self._login_lock:
            self._raise_if_integration_blocked()
            if self._authenticated:
                return
            if observed_generation != self._generation and self._login_error is not None:
                raise self._login_error
            self._refresh_from_generation = self._generation
            self._generation += 1
            self._cookies.clear()
            self._sync_client_cookies()
            try:
                await self._login()
            except SessionTransportError as exc:
                self._login_error = exc
                self._cookies.clear()
                self._sync_client_cookies()
                raise
            finally:
                self._refresh_from_generation = None
            self._login_error = None
            self._authenticated = True

    async def _login(self) -> None:
        raw_request = self._dialect.build_login_request(
            self._base_url, self._username, self._password
        )
        body = await raw_request.aread()
        request = self._client.build_request(
            raw_request.method,
            raw_request.url,
            content=body or None,
            headers=raw_request.headers,
            timeout=self._request_timeout_seconds,
            extensions=dict(raw_request.extensions),
        )
        request.headers.setdefault("Cookie", "")
        try:
            response = await self._client.send(request, follow_redirects=False)
        except httpx.HTTPError:
            raise SessionLoginError("Login is unavailable", reason="unavailable") from None
        if self._dialect.is_interactive_challenge(response):
            self._integration_blocked = True
            raise SessionLoginError(
                "Login requires interactive authentication", reason="interactive_challenge"
            )
        try:
            self._dialect.check_login_response(response)
        except SessionLoginError as exc:
            if exc.reason == "interactive_challenge":
                self._integration_blocked = True
            raise
        self._cookies.extract_cookies(response)
        if not self._cookie_header(f"{self._base_url}/"):
            raise SessionLoginError("Login returned no usable session", reason="unavailable")
        self._sync_client_cookies()

    def _expire_session(self, generation: int) -> None:
        if generation == self._generation:
            self._authenticated = False
            self._cookies.clear()
            self._sync_client_cookies()

    def _cookie_header(self, url: str) -> str:
        request = httpx.Request("POST", url)
        self._cookies.set_cookie_header(request)
        return str(request.headers.get("Cookie", ""))

    def _sync_client_cookies(self) -> None:
        self._client.cookies.clear()
        self._client.cookies.update(self._cookies)

    def _raise_if_integration_blocked(self) -> None:
        if self._integration_blocked:
            raise SessionLoginError(
                "Interactive authentication circuit is open", reason="interactive_challenge"
            )

    async def _post(
        self,
        path: str,
        data: Mapping[str, object] | Sequence[tuple[str, str]],
        *,
        write: bool,
        timeout_seconds: float | None,
        upload: MultipartUpload | None = None,
    ) -> httpx.Response:
        boundary = uuid4().hex
        return await self._send(
            "POST",
            path,
            _form_content(data) if upload is None else upload.multipart(boundary),
            write=write,
            timeout=timeout_seconds,
            content_type="application/x-www-form-urlencoded"
            if upload is None
            else f"multipart/form-data; boundary={boundary}",
        )

    async def _send(
        self,
        method: str,
        path: str,
        content: bytes | None,
        *,
        write: bool,
        timeout: float | None,
        content_type: str | None = None,
    ) -> httpx.Response:
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Request path must be same-origin and absolute")
        headers = {
            **self._default_headers,
            "Cookie": self._cookie_header(f"{self._base_url}{path}"),
        }
        if content_type is not None:
            headers["Content-Type"] = content_type
        try:
            response = await self._client.request(
                method,
                f"{self._base_url}{path}",
                content=content,
                headers=headers,
                timeout=timeout or self._request_timeout_seconds,
                follow_redirects=False,
            )
            self._sync_client_cookies()
            return response
        except httpx.HTTPError:
            raise SessionTransportError("Transport failed", result_unknown=write) from None


def _form_content(
    data: Mapping[str, object] | Sequence[tuple[str, str]],
) -> bytes:
    items = (
        [(key, str(value)) for key, value in data.items()]
        if isinstance(data, Mapping)
        else list(data)
    )
    return urlencode(items).encode("utf-8")
