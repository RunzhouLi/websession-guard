from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import parse_qs

import httpx
import pytest
from dialect import ExampleLoginDialect

from websession_guard import (
    DEFAULT_IDLE_SECONDS,
    AccountSessionPool,
    CredentialsInvalidError,
    SessionCredentials,
    SessionLoginError,
    VerifyOutcome,
)

BASE_URL = "https://app.example.test"


class FakeAuthServer:
    def __init__(self) -> None:
        self.passwords = {"alice": "alice-pw", "bob": "bob-pw"}
        self.challenged = {"carol"}
        self.unreachable = {"dave"}
        self.logins: dict[str, int] = {}
        self.seen: list[tuple[str, str]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/login":
            form = parse_qs(request.content.decode())
            user = form["username"][0]
            pw = form["password"][0]
            if user in self.unreachable:
                raise httpx.ConnectError("down", request=request)
            if user in self.challenged:
                return httpx.Response(200, text="<html>captcha required</html>")
            if self.passwords.get(user) != pw:
                return httpx.Response(200, json={"ok": False, "error": "Wrong credentials"})
            self.logins[user] = self.logins.get(user, 0) + 1
            token = f"{user}-{self.logins[user]}"
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"Set-Cookie": f"sid={token}; Path=/; Secure; HttpOnly"},
            )
        self.seen.append((request.url.path, request.headers.get("Cookie", "")))
        return httpx.Response(200, json={"ok": True, "cookie": request.headers.get("Cookie", "")})


def test_credentials_parsing_and_redaction() -> None:
    raw = json.dumps({"username": "alice", "password": "top-secret-value"}).encode()
    creds = SessionCredentials.from_json(raw)
    assert creds.username == "alice"
    assert creds.password == "top-secret-value"
    assert "top-secret-value" not in repr(creds)

    header = base64.b64encode(raw).decode()
    assert SessionCredentials.from_header(header) == creds


@pytest.mark.parametrize(
    "raw",
    [
        b"not-json",
        b"\xff\xfe",
        b"[]",
        b'{"username": "a"}',
        b'{"username": "a", "password": "b", "extra": "c"}',
        b'{"username": 123, "password": "b"}',
        b'{"username": "a", "password": true}',
        b'{"username": "", "password": "b"}',
        b'{"username": "a", "password": ""}',
        json.dumps({"username": "u" * 129, "password": "b"}).encode(),
        json.dumps({"username": "a", "password": "p" * 257}).encode(),
        json.dumps({"username": "a\nb", "password": "secret"}).encode(),
        json.dumps({"username": "alice", "password": "bad\x7fpass"}).encode(),
    ],
)
def test_credentials_reject_invalid_payloads_without_leaking_input(raw: bytes) -> None:
    with pytest.raises(CredentialsInvalidError) as exc_info:
        SessionCredentials.from_json(raw)
    assert "secret" not in str(exc_info.value)
    assert "bad" not in str(exc_info.value)


def test_credentials_reject_invalid_base64_header() -> None:
    with pytest.raises(CredentialsInvalidError):
        SessionCredentials.from_header("!!!not-base64!!!")


def test_pool_isolates_accounts_rebuilds_on_password_change_and_evicts_idle() -> None:
    async def run() -> None:
        server = FakeAuthServer()
        now = 100.0
        clients: list[httpx.AsyncClient] = []

        def new_client() -> httpx.AsyncClient:
            client = httpx.AsyncClient(transport=httpx.MockTransport(server.handle))
            clients.append(client)
            return client

        pool = AccountSessionPool(
            new_client,
            base_url=BASE_URL,
            dialect=ExampleLoginDialect(),
            request_timeout_seconds=5,
            clock=lambda: now,
        )
        try:
            alice = SessionCredentials("alice", "alice-pw")
            bob = SessionCredentials("bob", "bob-pw")

            s_alice = await pool.session(alice)
            s_bob = await pool.session(bob)
            assert s_alice is not s_bob

            r_alice = await s_alice.post_json("/api/whoami", {}, write=False)
            r_bob = await s_bob.post_json("/api/whoami", {}, write=False)
            assert r_alice["cookie"] == "sid=alice-1"
            assert r_bob["cookie"] == "sid=bob-1"

            # Reusing same credentials does not log in again.
            assert await pool.session(alice) is s_alice
            assert server.logins["alice"] == 1

            # Password change retires old client and logs in fresh.
            server.passwords["alice"] = "alice-pw-2"
            s_alice_new = await pool.session(SessionCredentials("alice", "alice-pw-2"))
            assert s_alice_new is not s_alice
            assert clients[0].is_closed
            assert server.logins["alice"] == 2

            # Advance clock past idle limit to evict bob.
            now += DEFAULT_IDLE_SECONDS + 1
            await pool.session(SessionCredentials("alice", "alice-pw-2"))
            assert clients[1].is_closed
        finally:
            await pool.aclose()
            assert all(c.is_closed for c in clients)

    asyncio.run(run())


def test_pool_verify_outcomes_and_circuit_breaker_recovery() -> None:
    async def run() -> None:
        server = FakeAuthServer()
        clients: list[httpx.AsyncClient] = []

        def new_client() -> httpx.AsyncClient:
            client = httpx.AsyncClient(transport=httpx.MockTransport(server.handle))
            clients.append(client)
            return client

        pool = AccountSessionPool(
            new_client,
            base_url=BASE_URL,
            dialect=ExampleLoginDialect(),
            request_timeout_seconds=5,
        )
        try:
            # Rejected credentials
            res_bad = await pool.verify(SessionCredentials("alice", "wrong"))
            assert res_bad == VerifyOutcome("rejected", "credentials_rejected", "Wrong credentials")

            # Interactive challenge
            res_challenge = await pool.verify(SessionCredentials("carol", "any"))
            assert res_challenge == VerifyOutcome("rejected", "interactive_challenge", None)

            # Unavailable re-raises SessionLoginError
            with pytest.raises(SessionLoginError) as exc_info:
                await pool.verify(SessionCredentials("dave", "any"))
            assert exc_info.value.reason == "unavailable"

            # Pool a session for carol while challenged (trips circuit), then lift via verify
            with pytest.raises(SessionLoginError):
                await pool.session(SessionCredentials("carol", "carol-pw"))

            server.challenged.remove("carol")
            server.passwords["carol"] = "carol-pw"
            assert await pool.verify(SessionCredentials("carol", "carol-pw")) == VerifyOutcome(
                "verified"
            )

            # Pooled session for carol is now usable and does not trigger another login
            carol_session = await pool.session(SessionCredentials("carol", "carol-pw"))
            resp = await carol_session.post_json("/api/ok", {}, write=False)
            assert resp["ok"] is True
            assert server.logins["carol"] == 1
        finally:
            await pool.aclose()
            assert all(c.is_closed for c in clients)

    asyncio.run(run())
