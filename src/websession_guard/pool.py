from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal

import httpx

from websession_guard.errors import CredentialsInvalidError, SessionLoginError
from websession_guard.protocols import LoginDialect
from websession_guard.session import DEFAULT_MAX_RESPONSE_BYTES, SafeWebSession

DEFAULT_IDLE_SECONDS = 12 * 60 * 60
MAX_USERNAME_LENGTH = 128
MAX_PASSWORD_LENGTH = 256


@dataclass(frozen=True)
class SessionCredentials:
    """User credentials parsed once at the request boundary; password is hidden from repr."""

    username: str
    password: str = field(repr=False)

    @classmethod
    def from_json(cls, raw: bytes) -> SessionCredentials:
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CredentialsInvalidError from None
        if not isinstance(document, dict) or set(document.keys()) != {"username", "password"}:
            raise CredentialsInvalidError
        username = document["username"]
        password = document["password"]
        if type(username) is not str or type(password) is not str:
            raise CredentialsInvalidError
        if not (1 <= len(username) <= MAX_USERNAME_LENGTH):
            raise CredentialsInvalidError
        if not (1 <= len(password) <= MAX_PASSWORD_LENGTH):
            raise CredentialsInvalidError
        if _has_control_characters(username) or _has_control_characters(password):
            raise CredentialsInvalidError
        return cls(username, password)

    @classmethod
    def from_header(cls, value: str) -> SessionCredentials:
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise CredentialsInvalidError from None
        return cls.from_json(raw)


def _has_control_characters(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


@dataclass(frozen=True)
class VerifyOutcome:
    outcome: Literal["verified", "rejected"]
    reason: Literal["credentials_rejected", "interactive_challenge"] | None = None
    message: str | None = None


@dataclass
class _Entry:
    password_digest: bytes
    client: httpx.AsyncClient
    session: SafeWebSession
    last_used: float


class AccountSessionPool:
    """One logged-in ``SafeWebSession`` per account, each on its own HTTP client.

    ``SafeWebSession`` owns its client's cookie jar, so accounts never share a client.
    Only the SHA-256 digest of the password is kept for detecting credential changes.
    """

    def __init__(
        self,
        new_client: Callable[[], httpx.AsyncClient],
        *,
        base_url: str,
        dialect: LoginDialect,
        request_timeout_seconds: float,
        idle_seconds: float = DEFAULT_IDLE_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        default_headers: Mapping[str, str] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._new_client = new_client
        self._base_url = base_url
        self._dialect = dialect
        self._request_timeout_seconds = request_timeout_seconds
        self._idle_seconds = idle_seconds
        self._max_response_bytes = max_response_bytes
        self._default_headers = default_headers
        self._clock = clock
        self._entries: dict[str, _Entry] = {}

    async def session(self, credentials: SessionCredentials) -> SafeWebSession:
        """Return a logged-in session; a login failure raises before any caller request."""

        digest = _digest(credentials)
        retired = self._take_idle()
        entry = self._entries.get(credentials.username)
        if entry is None or entry.password_digest != digest:
            if entry is not None:
                retired.append(entry.client)
            entry = self._open(credentials, digest)
            self._entries[credentials.username] = entry
        entry.last_used = self._clock()
        await _close(retired)
        await entry.session.ensure_login()
        return entry.session

    async def verify(self, credentials: SessionCredentials) -> VerifyOutcome:
        """Log in on a fresh client; success replaces the pooled entry and lifts its circuit."""

        entry = self._open(credentials, _digest(credentials))
        try:
            await entry.session.ensure_login()
        except SessionLoginError as exc:
            await entry.client.aclose()
            if exc.reason == "unavailable":
                raise
            return VerifyOutcome("rejected", exc.reason, exc.upstream_message)
        retired = self._take_idle()
        previous = self._entries.get(credentials.username)
        if previous is not None:
            retired.append(previous.client)
        self._entries[credentials.username] = entry
        await _close(retired)
        return VerifyOutcome("verified")

    async def aclose(self) -> None:
        clients = [entry.client for entry in self._entries.values()]
        self._entries.clear()
        await _close(clients)

    def _open(self, credentials: SessionCredentials, digest: bytes) -> _Entry:
        client = self._new_client()
        session = SafeWebSession(
            client,
            base_url=self._base_url,
            username=credentials.username,
            password=credentials.password,
            dialect=self._dialect,
            request_timeout_seconds=self._request_timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            default_headers=self._default_headers,
        )
        return _Entry(digest, client, session, self._clock())

    def _take_idle(self) -> list[httpx.AsyncClient]:
        cutoff = self._clock() - self._idle_seconds
        idle = [name for name, entry in self._entries.items() if entry.last_used < cutoff]
        return [self._entries.pop(name).client for name in idle]


def _digest(credentials: SessionCredentials) -> bytes:
    return hashlib.sha256(credentials.password.encode("utf-8")).digest()


async def _close(clients: list[httpx.AsyncClient]) -> None:
    for client in clients:
        await client.aclose()
