# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-04

### Added

- Per-guard access token revocation check via `JWT_ACCESS_REVOCATION_GUARDS` (SSO guards are always checked).

### Changed

- Redis keys are now hash-tagged by token family (`jwt_auth:{<familyId>}:...`), so refresh rotation and
  lookups work on Redis Cluster as well as standalone Redis. Existing Redis sessions are invalidated on
  upgrade.
- The `RefreshTokenRepository` contract now requires the family id in `find()` and no longer exposes the
  internal `consume()` / `revoke()` methods.

## [0.1.1] - 2026-12-04

### Changed

- Expanded the configuration reference in README (English and Chinese), documenting every config key, its
  `.env` name, default value, and meaning.

## [0.1.0] - 2026-12-04

### Added

- Dual token (short-lived access token + revocable refresh token) issuance.
- `JWTSubject` contract (`getJWTIdentifier`, `getJWTCustomClaims`) for authenticatable models.
- Multi-guard / multi-provider support with a `provider` token claim.
- Per-guard single sign-on (one active session) via `JWT_SINGLE_SIGN_ON` / `JWT_SINGLE_SIGN_ON_GUARDS`.
- Refresh token rotation with reuse detection and family revocation.
- Refresh rotation is wrapped in a database transaction (consume + insert).
- Redis rotation is atomic via a single Lua script.
- Rotation grace window with idempotent replay of the replacement refresh token (default 10s).
- Database and Redis refresh token repositories.
- Laravel guard driver (`jwt`), `JwtAuth` facade and `jwt-auth:secrets` command.
- Config and migrations publishing.
- `jwt-auth:prune` command to remove expired refresh token records (database driver).
