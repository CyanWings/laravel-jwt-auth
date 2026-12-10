<?php

declare(strict_types=1);

$int = static function (mixed $value, int $default): int {
    return $value === null || $value === '' ? $default : (int) $value;
};

return [
    /*
    |--------------------------------------------------------------------------
    | Default provider (optional)
    |--------------------------------------------------------------------------
    |
    | Only used when issuing tokens directly through TokenService without
    | passing a provider. The JwtAuth manager and the guards derive the
    | provider from config/auth.php, so normally you do not need this.
    |
    */
    'provider' => env('JWT_AUTH_PROVIDER'),

    /*
    |--------------------------------------------------------------------------
    | Default guard
    |--------------------------------------------------------------------------
    |
    | Optional. The guard used by the JwtAuth manager when no guard is given
    | explicitly. When null, the application's default guard is used only if
    | it uses the "jwt" driver; otherwise pass a guard explicitly. Guards can
    | have any name (e.g. "api", "admin", "order"); their provider is read
    | from config/auth.php.
    |
    */
    'guard' => env('JWT_AUTH_GUARD'),

    /*
    |--------------------------------------------------------------------------
    | Access token
    |--------------------------------------------------------------------------
    |
    | Access tokens are short lived and verified statelessly. They must use a
    | different secret than refresh tokens so that the two token types can
    | never be used interchangeably.
    |
    */
    'access' => [
        'secret' => env('JWT_ACCESS_SECRET'),
        'ttl' => $int(env('JWT_ACCESS_TTL'), 900),
        'algo' => 'HS256',
        'leeway' => $int(env('JWT_LEEWAY'), 30),
        'issuer' => env('JWT_ISSUER'),

        // Guards that must reject access tokens once their token family is no
        // longer active. Comma separated, e.g. "admin,api". SSO guards are
        // always checked. Enabling this makes access verification stateful
        // (one storage lookup per request) for the listed guards.
        'revocation_guards' => env('JWT_ACCESS_REVOCATION_GUARDS', ''),
    ],

    /*
    |--------------------------------------------------------------------------
    | Refresh token
    |--------------------------------------------------------------------------
    |
    | Refresh tokens are long lived, stored (hashed) and revocable. Every
    | refresh consumes the presented token and issues a new one in the same
    | family. A consumed/revoked token that is presented again is treated as
    | reuse and revokes the whole family.
    |
    */
    'refresh' => [
        'secret' => env('JWT_REFRESH_SECRET'),
        'ttl' => $int(env('JWT_REFRESH_TTL'), 60 * 60 * 24 * 14),
        'algo' => 'HS256',
        'leeway' => $int(env('JWT_LEEWAY'), 30),
        'issuer' => env('JWT_ISSUER'),

        // Seconds during which a just-rotated token may be replayed and get
        // the same replacement token back (protects against concurrent refresh).
        'reuse_grace_ttl' => $int(env('JWT_REUSE_GRACE_TTL'), 10),
    ],

    /*
    |--------------------------------------------------------------------------
    | Single sign-on (one active session per guard)
    |--------------------------------------------------------------------------
    |
    | When enabled, logging in through one of the listed guards revokes the
    | previous sessions of that same guard only (other guards are unaffected).
    | Guard names are comma separated, e.g. "api,admin".
    |
    */
    'single_sign_on' => [
        'enabled' => (bool) env('JWT_SINGLE_SIGN_ON', false),
        'guards' => env('JWT_SINGLE_SIGN_ON_GUARDS', ''),
    ],

    /*
    |--------------------------------------------------------------------------
    | Refresh token storage
    |--------------------------------------------------------------------------
    |
    | Supported drivers: "database", "redis".
    |
    | - database: uses the migration shipped with this package (table below).
    | - redis: stores each token in a key with a TTL; Redis performs cleanup.
    |
    */
    'storage' => [
        'driver' => env('JWT_AUTH_STORAGE') ?: 'database',

        // Database connection name (null = default connection).
        'connection' => env('JWT_AUTH_STORAGE_CONNECTION'),

        // Table used by the database driver.
        'table' => 'refresh_tokens',

        // Redis connection name (null = default connection).
        'redis_connection' => env('JWT_AUTH_REDIS_CONNECTION'),

        // Key prefix used by the redis driver.
        'prefix' => 'jwt_auth:',
    ],
];
