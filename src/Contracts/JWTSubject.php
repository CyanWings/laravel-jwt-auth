<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

interface JWTSubject extends Authenticatable
{
    /**
     * Get the value used as the token subject (the "sub" claim).
     */
    public function getJWTIdentifier(): int|string;

    /**
     * Extra claims to include in issued access tokens.
     *
     * @return array<string, mixed>
     */
    public function getJWTCustomClaims(): array;
}
