# Changelog

All notable changes to RobustAuth will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] - 2026-12-15

### Added
- `MAX_SESSION_AGE` (seconds, default `None`): an absolute limit on how long one sign-in may live. Refresh tokens slide
  forward each time a session is used, so an active session otherwise never ends. With the setting, a refresh made after
  that long since sign-in is refused (`ValueError`, a 400 from the refresh endpoint) and the session is revoked.


## [0.1.2] - 2026-12-09

### Fixed
- Added the missing `0003` migration. The models had drifted from the shipped
  migrations, so `makemigrations` in a project wanted to write one inside
  `site-packages`. It renames three indexes to Django's generated names and
  aligns `expires_at` and `LoginHistory.user` with the models.
- `@extend_schema` on `LoginView` decorated `get_serializer_class` instead of
  `post`, so the login summary, description and examples were dropped from the
  OpenAPI schema.
- `RevokeSessionView` now raises `NotFound` instead of returning a hand-built
  404, so a project's `EXCEPTION_HANDLER` can shape it. The default body is
  unchanged (`{"detail": "Session not found."}`).
- `LoginHistoryView` sliced the queryset with the raw `?limit=` string and raised
  `TypeError` whenever it was passed. It is now parsed, defaults to 50 on junk,
  and is limited to 1-200.


## [0.1.1] - 2026-06-03

### Fixed
- Corrected default `LOGIN_SERIALIZER` path from `robust_auth.serializers.UsernameLoginSerializer` to `robustauth.serializers.UsernameLoginSerializer`


## [0.1.0] - 2026-06-03

### Added
- Opaque token authentication with SHA-256 hashed storage
- Short-lived access tokens with configurable TTL
- Refresh token rotation — old token invalidated on every use
- Refresh token reuse detection with full family revocation
- Session model with UUID primary key and state tracking (`active`, `revoked`, `expired`)
- Session policies: `single`, `multi`, `max_count`
- Automatic oldest-session revocation when `MAX_SESSIONS` limit is hit
- Device and browser fingerprinting via optional `user-agents` library
- IP address and User-Agent tracking per session
- Login history audit log (`login_success`, `login_failure`, `logout`, `token_refresh`, `token_reuse`, `password_change`, `session_revoked`, `forced_logout`)
- Brute-force protection via configurable failure threshold and signals
- Automatic session revocation on password change
- Sliding session support with configurable inactivity TTL
- `RobustTokenAuthentication` DRF backend (`Bearer` and legacy `Token` prefix)
- `RobustAuthMiddleware` attaching `request.robust_session` to all requests
- 7 REST API endpoints: login, refresh, logout, logout-all, sessions list, session revoke, login history
- Django admin integration with session revocation action
- 5 extensibility signals: `user_logged_in`, `user_logged_out`, `token_reuse_detected`, `session_limit_reached`, `brute_force_threshold_hit`
- `robustauth_cleanup` management command with `--dry-run` support
- Initial migration
- Full test suite (31 tests)
- PyPI packaging via `pyproject.toml`

[Unreleased]: https://github.com/VictorAO-django/robustauth/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/VictorAO-django/robustauth/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/VictorAO-django/robustauth/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/VictorAO-django/robustauth/releases/tag/v0.1.0