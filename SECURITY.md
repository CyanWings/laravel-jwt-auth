# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅        |

The package is pre-1.0 until the first tagged release. Until then, please test against the latest `main`
commit.

## Reporting a Vulnerability

**Please do not open a public issue for security vulnerabilities.**

Preferred: open a private [GitHub Security Advisory](https://docs.github.com/en/code-security/security-advisories)
for this repository.

Alternative: email `<replace-with-your-security-email>` (replace before publishing).

Please include:

- affected version / commit,
- a minimal reproduction (request flow, token payload without real secrets),
- the impact you believe it has,
- an optional suggested fix.

We aim to acknowledge reports within **72 hours** and to provide a remediation timeline. Please give us a
reasonable window to ship a fix before public disclosure. Credit will be given unless you prefer to stay
anonymous.

## Security Model (summary)

- Access and refresh tokens are signed with **different secrets** and carry a `token_use` claim; they cannot
  be used interchangeably.
- Only HMAC algorithms (`HS256` / `HS384` / `HS512`) are accepted; secrets are length-checked.
- Tokens carry `provider` and `guard` claims; a guard rejects tokens issued for another guard/provider.
- Refresh tokens are stored **hashed** (SHA-256) and compared with `hash_equals`.
- Refresh rotation with reuse detection: a replayed (already consumed/revoked) token revokes the whole
  token family, after an optional short grace window.
- The database driver runs consume + insert in a transaction; the Redis driver uses a single Lua script.
- SSO-enabled guards additionally check the token family on every request, so already-issued access tokens
  can be revoked immediately for those guards.

## Not yet covered

- No formal third-party security audit has been performed. See `docs/security-audit.md` for the self-audit
  checklist and current status.
- Stateless access tokens of non-SSO guards cannot be revoked before they expire; keep their TTL short or
  use a guard-level token version / blacklist.
