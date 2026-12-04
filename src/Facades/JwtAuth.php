<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \CyanWings\LaravelJwtAuth\Support\TokenPair|null attempt(array<string, mixed> $credentials, ?string $guard = null, ?string $ip = null, ?string $userAgent = null)
 * @method static \CyanWings\LaravelJwtAuth\Support\TokenPair fromUser(\CyanWings\LaravelJwtAuth\Contracts\JWTSubject $user, ?string $guard = null, ?string $ip = null, ?string $userAgent = null)
 * @method static \CyanWings\LaravelJwtAuth\Support\TokenPair refresh(string $refreshToken, ?string $ip = null, ?string $userAgent = null)
 * @method static void revoke(string $refreshToken)
 * @method static void revokeAll(\Illuminate\Contracts\Auth\Authenticatable $user)
 *
 * @see \CyanWings\LaravelJwtAuth\JwtAuthManager
 */
class JwtAuth extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'jwt-auth';
    }
}
