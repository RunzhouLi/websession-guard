# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-09

### Fixed

- Rebuild login requests returned by `LoginDialect.build_login_request()` through `httpx.AsyncClient.build_request()` before sending so client default headers (`User-Agent`, `Accept`, `Accept-Encoding`, `Connection`, and any custom client headers) and cookies are merged consistently with regular requests while preserving dialect-defined header and timeout overrides.

## [0.1.0] - 2026-12-09

### Added

- `LoginDialect` protocol for decoupling target-system login, session expiry, and interactive challenge detection from session lifecycle management.
- `SafeWebSession` async HTTP session built on `httpx` with single-flight concurrent login, generational cookie isolation, automatic single retry for expired reads (`write=False` and `get_text()`), non-replaying writes (`write=True`) with `result_unknown=True` signaling, HTTP `403` permission failure isolation, and an interactive challenge circuit breaker (`integration_blocked=True`).
- `AccountSessionPool`, `SessionCredentials`, and `VerifyOutcome` for per-account isolated sessions with SHA-256 password change detection, strict JSON/base64 header credential parsing, idle eviction (default 12 hours), and fresh-client `verify()` probes that lift tripped circuit breakers.
- `serialize_form_entries()` for browser-accurate HTML form serialization following HTML / jQuery `serialize()` semantics, plus `MultipartUpload` for multipart file uploads.
- `SessionTransportError`, `SessionLoginError`, and `CredentialsInvalidError` exception hierarchy.
- Full `py.typed` typing support for Python 3.12 and 3.13.
