# Security Self-Audit

Status legend: ✅ reviewed / 🟡 reviewed with caveat / ⏳ not covered yet.

- Package: `cyan-wings/laravel-jwt-auth`
- Version: pre-release (`main`)
- Date: 2026-12-04
- Auditor: maintainer self-audit (no third-party audit yet)

## Scope

Token issuance, verification, refresh rotation, reuse detection, grace window, revocation, storage
(database and Redis), multi-guard/provider isolation, single sign-on (per guard), configuration and CLI.

## Threat model

| Threat | Mitigation |
| --- | --- |
| Forged / tampered token | HMAC signature verification, algorithm allowlist |
| Algorithm confusion / `alg=none` | Only `HS256`/`HS384`/`HS512` accepted via `Key` |
| Access token used as refresh (or vice versa) | Separate secrets + `token_use` claim |
| Refresh token stolen and replayed | Rotation + reuse detection + family revocation |
| Concurrent refresh / retries | Grace window with idempotent replay (default 10s) |
| Cross-model impersonation (`Admin` id == `User` id) | `provider` + `guard` claims checked by the guard |
| Session not revocable on password change | `revokeAll`; SSO guards also reject old access tokens |
| Weak/predictable secrets | CLI-generated 64-char secrets, length validation |
| Token leakage from storage | Refresh tokens stored hashed only (SHA-256) |
| Storage failure during rotation | DB transaction / Redis Lua atomicity |

## Checklist

### Token & signature

- ✅ Separate secrets for access and refresh tokens.
- ✅ `token_use` claim enforced on decode.
- ✅ HMAC algorithm allowlist (`HS256`/`HS384`/`HS512`).
- ✅ Secret length validated against the algorithm (256/384/512 bits).
- ✅ `sub`, `jti`, `provider`, `iat`, `exp` required; `nbf`/`exp` enforced by `firebase/php-jwt`.
- ✅ Clock skew configurable via `leeway`.
- ✅ Custom claims cannot override reserved claims (`array_merge($custom, $reserved)`).

### Refresh lifecycle

- ✅ Refresh tokens stored hashed; comparison uses `hash_equals`.
- ✅ Rotation on every refresh; old token marked used.
- ✅ Reuse detection revokes the whole family.
- ✅ Grace window is idempotent (read-only replay, no new storage records).
- ✅ Concurrent refresh: loser of the atomic consume re-checks and replays.
- ✅ Grace window configurable (`JWT_REUSE_GRACE_TTL`), `0` disables it.
- 🟡 Old `used` markers are retained until the token expires (needed for reuse detection). Memory is bounded
  but grows with refresh frequency; a family-tip redesign is planned.

### Revocation

- ✅ Single-session logout revokes the token family.
- ✅ `revokeAll` revokes every family of the authenticatable (all guards).
- ✅ `revokeAllForGuard` scopes revocation to one guard (used by SSO login).
- ✅ SSO guards reject access tokens whose family is no longer active.
- ✅ Guards listed in `JWT_ACCESS_REVOCATION_GUARDS` reject access tokens once their family is revoked.
- 🟡 Guards not listed there (and not SSO) keep stateless access tokens valid until `exp` (documented
  limitation; opt in per guard for immediate revocation).

### Storage

- ✅ Database driver: `guard`, `provider`, `family_id`, `expires_at` indexed where needed.
- ✅ Database rotation uses a transaction (fail-safe: old token stays valid on error).
- ✅ Redis rotation uses a single Lua script.
- ✅ Redis keys are hash-tagged by token family, so rotation and multi-key lookups are Redis Cluster safe.
- ✅ Redis keys carry TTLs; `prune` is a no-op there.
- ✅ `jwt-auth:prune` deletes expired DB rows in batches.
- ⏳ No `family-tip` optimization yet (planned for large scale).

### Multi-guard / multi-provider

- ✅ `provider` and `guard` claims are checked by the guard.
- ✅ `login()` verifies the model belongs to the guard's provider (Eloquent model class check).
- ✅ Arbitrary guard names work (no hardcoded `api`/`admin`).
- ✅ `JwtAuth` requires the guard to use the `jwt` driver.
- ✅ Default guard must be a JWT guard, otherwise a clear exception is thrown.

### Configuration & CLI

- ✅ Config/migrations are not auto-loaded; publishing is required.
- ✅ Missing config throws a clear `ConfigurationException`.
- ✅ `jwt-auth:secrets` writes to `.env`, refuses to overwrite without confirmation/`--force`, never prints
  secrets to logs by default.
- ✅ `.env.example` receives empty placeholders only.
- ✅ No secrets are committed in the repository.
- 🟡 `php artisan jwt-auth:secrets` writes to `.env`; ensure file permissions are correct in production.

### Error handling & logging

- ✅ Auth failures throw typed exceptions; guards convert them to `null`/401.
- ✅ No tokens or secrets are logged by the package.
- ✅ Invalid/expired/type-mismatch errors are distinguished internally.
- 🟡 Applications should not echo raw exceptions to clients.

### Dependencies & CI

- ✅ `composer audit`: no advisories (2026-12-04).
- ✅ `firebase/php-jwt` pinned to a maintained major (`^7.0`).
- ✅ PHPStan level 8, php-cs-fixer, PHPUnit.
- ✅ CI matrix: Laravel 12 (PHP 8.2/8.3/8.4) and Laravel 13 (PHP 8.3/8.4).
- 🟡 CodeQL does not currently support PHP, so it is not used. Consider running Semgrep or
  Psalm (taint analysis) as an additional SAST step before a release.

## Automated checks (2026-12-04)

| Check | Result |
| --- | --- |
| `composer audit` | no advisories |
| `composer validate` | valid |
| PHPUnit | 48 tests / 125 assertions pass |
| PHPStan level 8 | no errors |
| php-cs-fixer | clean |
| dangerous sinks (`eval`, `exec`, `unserialize`, ...) | none (Redis `EVAL` for Lua is expected) |
| weak crypto/random (`md5`, `sha1`, `rand`, ...) | none |
| committed `.env` / key files | none |

## Recommended external audit focus

1. Reuse-detection and grace-window edge cases (concurrency, timing).
2. Redis Lua atomicity and failure modes.
3. `provider`/`guard` claim forgery and cross-guard access.
4. SSO family-check bypass.
5. Secret management and error leakage.
6. Dependency surface of `firebase/php-jwt`.

## How to commission an audit

Provide the auditor with: this file, `SECURITY.md`, the tagged commit, a demo Laravel app, and the list above.
Ask for a written report with severity, reproduction, remediation, and a retest.
