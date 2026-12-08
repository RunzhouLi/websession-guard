from __future__ import annotations

from typing import Protocol

import httpx


class LoginDialect(Protocol):
    """Target-system rules for login requests, session expiry, and interactive challenges."""

    def build_login_request(
        self, base_url: str, username: str, password: str
    ) -> httpx.Request:
        """Build the HTTP login request for the target system."""
        ...

    def check_login_response(self, response: httpx.Response) -> None:
        """Validate a login response or raise ``SessionLoginError``."""
        ...

    def is_unauthenticated(self, response: httpx.Response) -> bool:
        """Return True when the response indicates the session has expired or is missing."""
        ...

    def is_interactive_challenge(self, response: httpx.Response) -> bool:
        """Return True when the response demands a captcha, MFA, or hardware-key challenge."""
        ...
