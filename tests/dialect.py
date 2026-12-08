from __future__ import annotations

import json
from typing import Any

import httpx

from websession_guard.errors import SessionLoginError


class ExampleLoginDialect:
    """Purely synthetic dialect for unit tests (uses generic /auth/login and JSON `ok`)."""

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
        location = response.headers.get("location", "").lower()
        payload = _json_object(response)
        if response.status_code in {401, 403} or "login" in location:
            raise _rejected(payload)
        if response.status_code != 200:
            raise SessionLoginError("Login is unavailable", reason="unavailable")
        if payload is None:
            raise SessionLoginError("Login returned invalid payload", reason="unavailable")
        if payload.get("ok") is False:
            raise _rejected(payload)
        if payload.get("ok") is not True:
            raise SessionLoginError("Login returned unexpected payload", reason="unavailable")

    def is_unauthenticated(self, response: httpx.Response) -> bool:
        location = response.headers.get("location", "").lower()
        if response.status_code == 401 or "login" in location:
            return True
        content_type = response.headers.get("content-type", "").lower()
        prefix = response.content[:4096].decode("utf-8", errors="ignore").lower()
        return "text/html" in content_type and 'name="username"' in prefix

    def is_interactive_challenge(self, response: httpx.Response) -> bool:
        payload = _json_object(response)
        if response.status_code == 200 and payload is not None and payload.get("ok") is True:
            return False
        prefix = response.content[:8192].decode("utf-8", errors="ignore").lower()
        return any(marker in prefix for marker in ("captcha", "mfa-challenge"))


def _json_object(response: httpx.Response) -> dict[str, Any] | None:
    try:
        payload = response.json()
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _rejected(payload: dict[str, Any] | None) -> SessionLoginError:
    raw = payload.get("error") if payload else None
    text = raw.strip()[:200] if isinstance(raw, str) and raw.strip() else None
    return SessionLoginError(
        "Login was rejected",
        reason="credentials_rejected",
        upstream_message=text,
    )
