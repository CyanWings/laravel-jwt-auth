# Laravel JWT Auth (dual token)

English | [简体中文](README.zh-CN.md)

Short-lived **access token** + long-lived, revocable **refresh token** authentication for Laravel 12 / 13.

Unlike `tymon/jwt-auth`, the two token types use separate secrets and are managed as a lifecycle: refresh
tokens are stored hashed, rotated on every use, and a replayed (already used/revoked) refresh token
revokes the whole token family once the reuse grace window has passed.

## Requirements

- PHP >= 8.2 (Laravel 13 requires PHP >= 8.3)
- Laravel 12 or 13
- Database (default) or Redis for refresh token storage

## Installation

```bash
# 1. Install the package
composer require cyan-wings/laravel-jwt-auth

# 2. Publish the config and migration (both are required; the package does not auto-load them)
php artisan vendor:publish --tag=jwt-auth

#    ...or publish only the config / only the migration
php artisan vendor:publish --tag=jwt-auth-config
php artisan vendor:publish --tag=jwt-auth-migrations

# 3. Run the migration (creates the refresh_tokens table)
php artisan migrate

# 4. Generate JWT_ACCESS_SECRET / JWT_REFRESH_SECRET and write them into .env
#    (it asks before overwriting existing secrets)
php artisan jwt-auth:secrets

#    ...or overwrite without confirmation
php artisan jwt-auth:secrets --force

# 5. Rebuild the config cache after changing .env / config values (e.g. in production)
php artisan config:cache
```

Notes:

- `jwt-auth:secrets` fails if `.env` does not exist.
- When `.env.example` exists, it ensures the empty keys `JWT_ACCESS_SECRET=`, `JWT_REFRESH_SECRET=`,
  `JWT_ACCESS_TTL=` and `JWT_REFRESH_TTL=` are present, without duplicating existing keys.
- If the config is not published, any token operation throws a `ConfigurationException` telling you to
  publish it.
- Token lifetimes are configurable via `JWT_ACCESS_TTL` and `JWT_REFRESH_TTL` (seconds). Leaving them empty
  falls back to the defaults (`900` / `1209600`).

Configure a guard in `config/auth.php`:

```php
'guards' => [
    'api' => [
        'driver' => 'jwt',
        'provider' => 'users',
    ],
],
```

`api` is just an example name — use whatever guard name your app defines (e.g. `order`). If your app's
default guard is not a JWT guard, set `JWT_AUTH_GUARD` or pass the guard name explicitly to
`JwtAuth::attempt()` / `fromUser()`.

The model used to issue tokens (e.g. `User`) must implement `CyanWings\LaravelJwtAuth\Contracts\JWTSubject`:

```php
use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable implements JWTSubject
{
    public function getJWTIdentifier(): int|string
    {
        return $this->getKey();
    }

    /** @return array<string, mixed> */
    public function getJWTCustomClaims(): array
    {
        return []; // extra claims merged into issued access tokens
    }
}
```

### Multiple guards / models

Each guard resolves its own provider, so you can authenticate different models (e.g. `User` and `Admin`):

```php
'guards' => [
    'api'   => ['driver' => 'jwt', 'provider' => 'users'],
    'admin' => ['driver' => 'jwt', 'provider' => 'admins'],
],

'providers' => [
    'users'  => ['driver' => 'eloquent', 'model' => App\Models\User::class],
    'admins' => ['driver' => 'eloquent', 'model' => App\Models\Admin::class],
],
```

Tokens carry a `provider` claim, and a guard only accepts tokens issued for its own provider. This prevents an
`Admin` token from being treated as a `User` with the same id. Both models must implement `JWTSubject`.

Guard names are arbitrary — `api` and `admin` are just examples. A guard named `order` configured the same
way works identically, e.g. `Auth::guard('order')->login($order)` or `JwtAuth::fromUser($order, 'order')`.

### Single sign-on (one session per guard)

Enable one active session per guard:

```dotenv
JWT_SINGLE_SIGN_ON=true
JWT_SINGLE_SIGN_ON_GUARDS=api,admin
```

When enabled, a successful login on one of the listed guards revokes the previous sessions of **that guard
only**; other guards are unaffected. Already-issued access tokens from the old session are rejected too,
because their token family is no longer active. Guards that are not listed keep normal multi-session
behaviour.

## Usage

```php
use CyanWings\LaravelJwtAuth\Facades\JwtAuth;

// Login: validate credentials and issue a pair.
$pair = JwtAuth::attempt(['email' => $request->email, 'password' => $request->password]);

if ($pair === null) {
    return response()->json(['message' => 'Invalid credentials'], 401);
}

return response()->json($pair->toArray());
// { token_type, access_token, expires_in, refresh_token, refresh_expires_in }

// Issue tokens for an already authenticated user.
$pair = JwtAuth::fromUser($user);

// Multi-guard: pass the guard name explicitly.
$pair = JwtAuth::attempt(['email' => $admin->email, 'password' => $request->password], 'admin');
$pair = JwtAuth::fromUser($admin, 'admin');

// Refresh: consumes the presented token and rotates it.
$pair = JwtAuth::refresh($request->input('refresh_token'));

// Logout: revoke the whole token family.
JwtAuth::revoke($request->input('refresh_token'));

// Revoke every session of a user (password change, ban, ...).
JwtAuth::revokeAll($user);
```

### Login through the guard

You can also call `attempt()` on the guard itself. It returns `false` on invalid credentials, or an array
with the tokens and their lifetimes on success:

```php
use Illuminate\Support\Facades\Auth;

$tokens = Auth::guard('api')->attempt([
    'email' => $request->input('email'),
    'password' => $request->input('password'),
]);

if ($tokens === false) {
    return response()->json(['message' => 'Invalid credentials'], 401);
}

return response()->json($tokens);
// { token_type, access_token, expires_in, refresh_token, refresh_expires_in }

// Any credential fields supported by the provider work, e.g. phone:
$tokens = Auth::guard('api')->attempt([
    'phone' => $request->input('phone'),
    'password' => $request->input('password'),
]);
```

If you have already resolved and verified the model, log it in directly:

```php
$tokens = Auth::guard('api')->login($user);
```

The model must belong to the guard's provider; logging an `Admin` into the `api` guard throws a
`ConfigurationException`.

Protect routes with the built-in Laravel auth middleware:

```php
Route::middleware('auth:api')->get('/me', fn () => request()->user());
```

## Response format

```json
{
    "token_type": "Bearer",
    "access_token": "eyJ...",
    "expires_in": 900,
    "refresh_token": "eyJ...",
    "refresh_expires_in": 1209600
}
```

## Configuration

| Key | Env | Default | Description |
| --- | --- | --- | --- |
| `jwt-auth.access.secret` | `JWT_ACCESS_SECRET` | — | Access token secret (required) |
| `jwt-auth.access.ttl` | `JWT_ACCESS_TTL` | `900` | Access token lifetime (seconds) |
| `jwt-auth.refresh.secret` | `JWT_REFRESH_SECRET` | — | Refresh token secret (required) |
| `jwt-auth.refresh.ttl` | `JWT_REFRESH_TTL` | `1209600` | Refresh token lifetime (seconds) |
| `jwt-auth.refresh.reuse_grace_ttl` | `JWT_REUSE_GRACE_TTL` | `10` | Seconds a just-rotated token may be replayed and receive the same replacement |
| `jwt-auth.storage.driver` | `JWT_AUTH_STORAGE` | `database` | `database` or `redis` |
| `jwt-auth.storage.table` | — | `refresh_tokens` | Table for the database driver |
| `jwt-auth.storage.connection` | `JWT_AUTH_STORAGE_CONNECTION` | default | Database connection name |
| `jwt-auth.storage.redis_connection` | `JWT_AUTH_REDIS_CONNECTION` | default | Redis connection name |
| `jwt-auth.storage.prefix` | — | `jwt_auth:` | Redis key prefix |
| `jwt-auth.single_sign_on.enabled` | `JWT_SINGLE_SIGN_ON` | `false` | Keep only one active session per listed guard |
| `jwt-auth.single_sign_on.guards` | `JWT_SINGLE_SIGN_ON_GUARDS` | — | Comma-separated guard names that enforce single sign-on |
| `jwt-auth.provider` | `JWT_AUTH_PROVIDER` | — | Optional default provider for direct `TokenService` usage |
| `jwt-auth.guard` | `JWT_AUTH_GUARD` | app default, if it is a jwt guard | Guard used by the `JwtAuth` manager when none is given |

Additional keys: `access.algo` / `refresh.algo` (HMAC algorithm, `HS256` by default),
`access.issuer` / `refresh.issuer` (`JWT_ISSUER`), and `access.leeway` / `refresh.leeway`
(`JWT_LEEWAY`, clock-skew tolerance in seconds).

## Security model

- Access and refresh tokens are signed with **different secrets** and carry a `token_use` claim; a token can
  never be used as the other type.
- Tokens carry `guard` and `provider` claims; a guard rejects tokens issued for a different guard or
  provider, preventing cross-model identity collisions.
- Only HMAC algorithms (`HS256`/`HS384`/`HS512`) are accepted, preventing algorithm confusion.
- Refresh tokens are stored **hashed** (SHA-256); the stored fingerprint is compared with `hash_equals`.
- Rotation + reuse detection: replaying a used or revoked token after the grace window revokes its whole
  family.
- **Grace window**: within `reuse_grace_ttl` seconds a rotated token may be replayed (concurrent requests,
  client retries) and receives the *same* replacement refresh token instead of invalidating the family.
  After the window, replay is treated as reuse. Set the TTL to `0` to disable it.
- On the database driver, consuming the old token and inserting the new one run in a **single
  transaction**, so a storage failure rolls back and leaves the old token usable (fail-safe).
- `sub`, `jti`, `token_use`, `provider`, `iat`, `exp` are mandatory; clock skew is configurable via `leeway`.
- Stateless access tokens cannot be revoked individually — keep their TTL short and revoke the refresh
  family when a session must end.

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md). The current self-audit checklist
and automated-check results are in [docs/security-audit.md](docs/security-audit.md). The package has **not**
yet had a formal third-party audit.

## Redis driver notes

The Redis driver stores each refresh token in its own key with a TTL, plus small marker keys for
`used`/`revoked` state and sets for family/user indexes. TTLs mirror the refresh token lifetime, so Redis
performs the cleanup; `prune()` is a no-op.

Rotation is performed by a single **Lua script**, so consuming the old token and writing the replacement
happen atomically in one round trip. The keys are not hash-tagged, so on a Redis Cluster all keys involved
in a rotation must live in the same slot; for clustered deployments prefer the database driver or run the
refresh storage on a dedicated single-node Redis.

## Maintenance (database driver)

Expired refresh token records are not deleted automatically. Schedule the prune command:

```php
// routes/console.php (Laravel 11+) or your console kernel
$schedule->command('jwt-auth:prune')->daily();
```

```bash
# Delete records that have already expired (default)
php artisan jwt-auth:prune

# Keep a 7-day audit window past expiry
php artisan jwt-auth:prune --days=7

# Tune the delete batch size (default 1000)
php artisan jwt-auth:prune --chunk=500
```

The Redis driver stores tokens with a TTL, so `jwt-auth:prune` is a no-op there.

## Testing

```bash
composer test        # phpunit
composer analyse     # phpstan
composer cs          # php-cs-fixer (dry run)
```

## License

MIT.
