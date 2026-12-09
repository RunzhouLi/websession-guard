from __future__ import annotations

import asyncio
from urllib.parse import parse_qs

import httpx
import pytest
from dialect import ExampleLoginDialect

from websession_guard import (
    MultipartUpload,
    SafeWebSession,
    SessionLoginError,
    SessionTransportError,
)

BASE_URL = "https://app.example.test"


def _session(
    handler: httpx.AsyncBaseTransport | httpx.MockTransport,
    *,
    username: str = "alice",
    password: str = "secret-1",
    max_response_bytes: int = 1024,
    default_headers: dict[str, str] | None = None,
) -> tuple[httpx.AsyncClient, SafeWebSession]:
    client = httpx.AsyncClient(transport=handler)
    session = SafeWebSession(
        client,
        base_url=BASE_URL,
        username=username,
        password=password,
        dialect=ExampleLoginDialect(),
        request_timeout_seconds=5,
        max_response_bytes=max_response_bytes,
        default_headers=default_headers,
    )
    return client, session


def _login_ok(cookie: str = "sid-1") -> httpx.Response:
    return httpx.Response(
        200,
        json={"ok": True},
        headers={"Set-Cookie": f"session_id={cookie}; Path=/; Secure; HttpOnly"},
    )


def test_concurrent_requests_trigger_single_login() -> None:
    async def run() -> None:
        login_calls = 0
        login_started = asyncio.Event()
        allow_login = asyncio.Event()

        async def handle(request: httpx.Request) -> httpx.Response:
            nonlocal login_calls
            if request.url.path == "/auth/login":
                login_calls += 1
                login_started.set()
                await allow_login.wait()
                return _login_ok("sid-1")
            assert request.headers["Cookie"] == "session_id=sid-1"
            return httpx.Response(200, json={"ok": True, "path": request.url.path})

        client, session = _session(httpx.MockTransport(handle))
        try:
            t1 = asyncio.create_task(session.post_json("/api/a", {"k": "1"}, write=False))
            t2 = asyncio.create_task(session.post_json("/api/b", {"k": "2"}, write=False))
            await login_started.wait()
            await asyncio.sleep(0)
            allow_login.set()
            r1, r2 = await asyncio.gather(t1, t2)
            assert login_calls == 1
            assert r1["path"] == "/api/a"
            assert r2["path"] == "/api/b"
        finally:
            await client.aclose()

    asyncio.run(run())


def test_concurrent_waiters_share_login_failure_then_subsequent_call_retries() -> None:
    async def run() -> None:
        login_calls = 0
        login_started = asyncio.Event()
        allow_login = asyncio.Event()

        async def handle(request: httpx.Request) -> httpx.Response:
            nonlocal login_calls
            if request.url.path == "/auth/login":
                login_calls += 1
                if login_calls == 1:
                    login_started.set()
                    await allow_login.wait()
                    return httpx.Response(503)
                return _login_ok("sid-2")
            return httpx.Response(200, json={"ok": True})

        client, session = _session(httpx.MockTransport(handle))
        try:
            t1 = asyncio.create_task(session.ensure_login())
            t2 = asyncio.create_task(session.ensure_login())
            await login_started.wait()
            await asyncio.sleep(0)
            allow_login.set()
            results = await asyncio.gather(t1, t2, return_exceptions=True)
            assert login_calls == 1
            assert all(
                isinstance(r, SessionLoginError) and r.reason == "unavailable" for r in results
            )

            # A subsequent caller starts a fresh login attempt and succeeds.
            data = await session.post_json("/api/ping", {}, write=False)
            assert data == {"ok": True}
            assert login_calls == 2
        finally:
            await client.aclose()

    asyncio.run(run())


def test_late_response_from_expired_generation_cannot_overwrite_newer_cookies() -> None:
    async def run() -> None:
        login_count = 0
        late_started = asyncio.Event()
        release_late = asyncio.Event()
        seen_cookies: list[str] = []

        async def handle(request: httpx.Request) -> httpx.Response:
            nonlocal login_count
            if request.url.path == "/auth/login":
                login_count += 1
                return _login_ok(f"sid-{login_count}")
            cookie = request.headers.get("Cookie", "")
            seen_cookies.append(cookie)
            if request.url.path == "/api/slow":
                late_started.set()
                await release_late.wait()
                return httpx.Response(
                    200,
                    json={"ok": True},
                    headers={"Set-Cookie": "session_id=stale-cookie; Path=/"},
                )
            if request.url.path == "/api/trigger-refresh" and cookie == "session_id=sid-1":
                return httpx.Response(401)
            return httpx.Response(200, json={"ok": True})

        client, session = _session(httpx.MockTransport(handle))
        try:
            await session.ensure_login()
            slow_task = asyncio.create_task(session.post_json("/api/slow", {}, write=False))
            await late_started.wait()

            # Trigger session refresh to generation 2 while /api/slow is still in flight.
            await session.post_json("/api/trigger-refresh", {}, write=False)
            release_late.set()
            await slow_task

            # Next call must still send sid-2, never stale-cookie.
            await session.post_json("/api/after", {}, write=False)
            assert seen_cookies[-1] == "session_id=sid-2"
        finally:
            await client.aclose()

    asyncio.run(run())


def test_read_retries_once_on_expired_session_then_fails_if_still_unauthenticated() -> None:
    async def run() -> None:
        logins = 0
        calls = 0

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal logins, calls
            if request.url.path == "/auth/login":
                logins += 1
                return _login_ok(f"sid-{logins}")
            calls += 1
            if request.url.path == "/api/flaky" and calls == 1:
                return httpx.Response(401)
            if request.url.path == "/api/always-expired":
                return httpx.Response(302, headers={"Location": "/auth/login"})
            return httpx.Response(200, json={"ok": True, "calls": calls})

        client, session = _session(httpx.MockTransport(handle))
        try:
            result = await session.post_json("/api/flaky", {}, write=False)
            assert result == {"ok": True, "calls": 2}
            assert logins == 2

            with pytest.raises(SessionTransportError) as exc_info:
                await session.post_json("/api/always-expired", {}, write=False)
            assert exc_info.value.result_unknown is False
            assert exc_info.value.integration_blocked is False
        finally:
            await client.aclose()

    asyncio.run(run())


def test_write_never_replays_on_expiry_server_error_or_transport_failure() -> None:
    async def run() -> None:
        write_attempts = 0
        mode = "expired"

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal write_attempts
            if request.url.path == "/auth/login":
                return _login_ok("sid-1")
            write_attempts += 1
            if mode == "expired":
                return httpx.Response(401)
            if mode == "502":
                return httpx.Response(502)
            if mode == "429":
                return httpx.Response(429)
            if mode == "bad-json":
                return httpx.Response(200, content=b"not-json")
            if mode == "non-dict":
                return httpx.Response(200, json=[1, 2, 3])
            if mode == "oversized":
                return httpx.Response(200, content=b"{" + b"a" * 2048 + b"}")
            raise httpx.ReadTimeout("timed out", request=request)

        client, session = _session(httpx.MockTransport(handle), max_response_bytes=128)
        try:
            for case in ("expired", "502", "429", "bad-json", "non-dict", "oversized", "timeout"):
                mode = case
                before = write_attempts
                with pytest.raises(SessionTransportError) as exc_info:
                    await session.post_json("/api/mutate", {"id": "1"}, write=True)
                assert write_attempts == before + 1, f"write replayed for {case}"
                assert exc_info.value.result_unknown is True
        finally:
            await client.aclose()

    asyncio.run(run())


def test_403_does_not_relogin_and_400_sets_result_unknown_false() -> None:
    async def run() -> None:
        logins = 0

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal logins
            if request.url.path == "/auth/login":
                logins += 1
                return _login_ok("sid-1")
            if request.url.path == "/api/forbidden":
                return httpx.Response(403)
            if request.url.path == "/api/bad-request":
                return httpx.Response(400)
            return httpx.Response(200, text="ok")

        client, session = _session(httpx.MockTransport(handle))
        try:
            with pytest.raises(SessionTransportError) as e_read:
                await session.post_json("/api/forbidden", {}, write=False)
            assert e_read.value.result_unknown is False

            with pytest.raises(SessionTransportError) as e_write:
                await session.post_json("/api/forbidden", {}, write=True)
            assert e_write.value.result_unknown is True

            with pytest.raises(SessionTransportError) as e_get:
                await session.get_text("/api/forbidden")
            assert e_get.value.result_unknown is False

            with pytest.raises(SessionTransportError) as e_400:
                await session.post_json("/api/bad-request", {}, write=True)
            assert e_400.value.result_unknown is False

            assert logins == 1
        finally:
            await client.aclose()

    asyncio.run(run())


def test_interactive_challenge_trips_circuit_breaker() -> None:
    async def run() -> None:
        calls = 0

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if request.url.path == "/auth/login":
                return _login_ok("sid-1")
            return httpx.Response(200, text="<html>Please complete captcha</html>")

        client, session = _session(httpx.MockTransport(handle))
        try:
            with pytest.raises(SessionTransportError) as exc_info:
                await session.post_json("/api/action", {}, write=True)
            assert exc_info.value.integration_blocked is True
            assert exc_info.value.result_unknown is True
            calls_after_trip = calls

            # Subsequent calls fail fast without touching the network.
            with pytest.raises(SessionLoginError) as blocked:
                await session.post_json("/api/action", {}, write=False)
            assert blocked.value.reason == "interactive_challenge"
            assert blocked.value.integration_blocked is True
            assert blocked.value.result_unknown is False
            assert calls == calls_after_trip
        finally:
            await client.aclose()

    asyncio.run(run())


def test_login_challenge_and_failure_modes() -> None:
    async def run() -> None:
        # 1. Interactive challenge during login
        client, session = _session(
            httpx.MockTransport(lambda req: httpx.Response(200, text="mfa-challenge required"))
        )
        try:
            with pytest.raises(SessionLoginError) as exc_info:
                await session.ensure_login()
            assert exc_info.value.reason == "interactive_challenge"
            assert exc_info.value.integration_blocked is True
        finally:
            await client.aclose()

        # 2. Rejected credentials with upstream message
        client, session = _session(
            httpx.MockTransport(
                lambda req: httpx.Response(200, json={"ok": False, "error": " Invalid password "})
            )
        )
        try:
            with pytest.raises(SessionLoginError) as exc_info:
                await session.ensure_login()
            assert exc_info.value.reason == "credentials_rejected"
            assert exc_info.value.upstream_message == "Invalid password"
        finally:
            await client.aclose()

        # 3. Missing session cookie on 200 ok
        client, session = _session(
            httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
        )
        try:
            with pytest.raises(SessionLoginError) as exc_info:
                await session.ensure_login()
            assert exc_info.value.reason == "unavailable"
        finally:
            await client.aclose()

        # 4. Network error during login
        def boom(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        client, session = _session(httpx.MockTransport(boom))
        try:
            with pytest.raises(SessionLoginError) as exc_info:
                await session.ensure_login()
            assert exc_info.value.reason == "unavailable"
        finally:
            await client.aclose()

    asyncio.run(run())


def test_post_value_supports_bare_literals_sequence_forms_and_multipart_upload() -> None:
    async def run() -> None:
        seen_bodies: list[tuple[str, bytes]] = []

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/auth/login":
                return _login_ok("sid-1")
            seen_bodies.append((request.headers["Content-Type"], request.content))
            return httpx.Response(200, json=True)

        client, session = _session(httpx.MockTransport(handle))
        try:
            val = await session.post_value(
                "/api/seq", [("tag", "a"), ("tag", "b")], write=False
            )
            assert val is True
            assert parse_qs(seen_bodies[0][1].decode()) == {"tag": ["a", "b"]}

            upload = MultipartUpload(
                field='file"1',
                filename="report\r\n.csv",
                content=b"col1,col2\n1,2\n",
                content_type="text/csv",
                fields=(("mode", "import"),),
            )
            val2 = await session.post_value("/api/upload", {}, write=True, upload=upload)
            assert val2 is True
            ctype, body = seen_bodies[1]
            assert ctype.startswith("multipart/form-data; boundary=")
            assert b'name="mode"\r\n\r\nimport\r\n' in body
            assert b'name="file%221"; filename="report%0D%0A.csv"' in body
            assert b"col1,col2\n1,2\n" in body
        finally:
            await client.aclose()

    asyncio.run(run())


def test_get_text_refreshes_session_ignores_challenge_text_and_checks_limits() -> None:
    async def run() -> None:
        logins = 0
        page_calls = 0

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal logins, page_calls
            if request.url.path == "/auth/login":
                logins += 1
                return _login_ok(f"sid-{logins}")
            if request.url.path == "/page/form":
                page_calls += 1
                if page_calls == 1:
                    return httpx.Response(
                        200,
                        text='<form><input name="username"></form>',
                        headers={"Content-Type": "text/html"},
                    )
                return httpx.Response(
                    200,
                    text="<p>Enter captcha instructions here</p>",
                    headers={"Content-Type": "text/html"},
                )
            if request.url.path == "/page/always-login":
                return httpx.Response(401)
            if request.url.path == "/page/500":
                return httpx.Response(500)
            return httpx.Response(200, text="x" * 256)

        client, session = _session(httpx.MockTransport(handle), max_response_bytes=128)
        try:
            html = await session.get_text("/page/form")
            assert "captcha instructions" in html
            assert logins == 2

            with pytest.raises(SessionTransportError):
                await session.get_text("/page/always-login")
            with pytest.raises(SessionTransportError):
                await session.get_text("/page/500")
            with pytest.raises(SessionTransportError):
                await session.get_text("/page/huge")
        finally:
            await client.aclose()

    asyncio.run(run())


def test_invalid_paths_and_custom_default_headers() -> None:
    async def run() -> None:
        captured_headers: dict[str, str] = {}

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/auth/login":
                return _login_ok("sid-1")
            captured_headers.update(dict(request.headers))
            return httpx.Response(200, json={"ok": True})

        client, session = _session(
            httpx.MockTransport(handle), default_headers={"X-Custom": "yes"}
        )
        try:
            await session.post_json("/api/custom", {}, write=False)
            assert captured_headers["x-custom"] == "yes"
            assert "x-requested-with" not in captured_headers

            with pytest.raises(ValueError):
                await session.post_json("relative/path", {}, write=False)
            with pytest.raises(ValueError):
                await session.post_json("//other.example.test/api", {}, write=False)
        finally:
            await client.aclose()

    asyncio.run(run())


def test_login_request_merges_client_default_headers_matching_normal_requests() -> None:
    async def run() -> None:
        captured: dict[str, dict[str, str]] = {}

        def handle(request: httpx.Request) -> httpx.Response:
            captured[request.url.path] = dict(request.headers)
            if request.url.path == "/auth/login":
                return _login_ok("sid-1")
            return httpx.Response(200, json={"ok": True})

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(handle),
            headers={"X-Client-Default": "from-client"},
        )
        session = SafeWebSession(
            client,
            base_url=BASE_URL,
            username="alice",
            password="secret-1",
            dialect=ExampleLoginDialect(),
            request_timeout_seconds=5,
        )
        try:
            await session.post_json("/api/ping", {"k": "1"}, write=False)
        finally:
            await client.aclose()

        login_headers = captured["/auth/login"]
        normal_headers = captured["/api/ping"]

        assert set(login_headers.keys()) == set(normal_headers.keys())
        for name in (
            "host",
            "user-agent",
            "accept",
            "accept-encoding",
            "connection",
            "x-client-default",
        ):
            assert login_headers[name] == normal_headers[name]
        assert login_headers["x-client-default"] == "from-client"

    asyncio.run(run())


def test_login_dialect_headers_and_timeout_override_client_defaults() -> None:
    class CustomHeaderDialect(ExampleLoginDialect):
        def build_login_request(
            self, base_url: str, username: str, password: str
        ) -> httpx.Request:
            return httpx.Request(
                "POST",
                f"{base_url}/auth/login",
                data={"username": username, "password": password},
                headers={
                    "User-Agent": "dialect-agent/1.0",
                    "X-Shared": "from-dialect",
                },
                extensions={"timeout": httpx.Timeout(42).as_dict()},
            )

    async def run() -> None:
        seen_login: list[httpx.Request] = []

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/auth/login":
                seen_login.append(request)
                return _login_ok("sid-1")
            return httpx.Response(200, json={"ok": True})

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(handle),
            headers={
                "User-Agent": "client-agent/1.0",
                "X-Shared": "from-client",
                "X-Client-Only": "kept",
            },
        )
        session = SafeWebSession(
            client,
            base_url=BASE_URL,
            username="alice",
            password="secret-1",
            dialect=CustomHeaderDialect(),
            request_timeout_seconds=5,
        )
        try:
            await session.ensure_login()
        finally:
            await client.aclose()

        assert len(seen_login) == 1
        req = seen_login[0]
        assert req.headers["user-agent"] == "dialect-agent/1.0"
        assert req.headers["x-shared"] == "from-dialect"
        assert req.headers["x-client-only"] == "kept"
        assert req.headers["accept"] == "*/*"
        assert req.headers["cookie"] == ""
        assert req.extensions["timeout"] == httpx.Timeout(42).as_dict()

    asyncio.run(run())
