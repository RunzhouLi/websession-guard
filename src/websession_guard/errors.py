from __future__ import annotations

from typing import Literal

LoginFailureReason = Literal["credentials_rejected", "interactive_challenge", "unavailable"]


class SessionTransportError(RuntimeError):
    """Transport, protocol, or session-state failure for an upstream web request."""

    def __init__(
        self,
        message: str,
        *,
        result_unknown: bool,
        integration_blocked: bool = False,
    ) -> None:
        super().__init__(message)
        self.result_unknown = result_unknown
        self.integration_blocked = integration_blocked


class SessionLoginError(SessionTransportError):
    """A login that failed before any request of the caller was sent."""

    def __init__(
        self,
        message: str,
        *,
        reason: LoginFailureReason,
        upstream_message: str | None = None,
    ) -> None:
        super().__init__(
            message,
            result_unknown=False,
            integration_blocked=reason == "interactive_challenge",
        )
        self.reason = reason
        self.upstream_message = upstream_message


class CredentialsInvalidError(ValueError):
    """Presented credentials failed validation; intentionally carries no input."""
