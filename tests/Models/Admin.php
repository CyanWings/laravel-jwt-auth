<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Models;

use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use Illuminate\Foundation\Auth\User as Authenticatable;

class Admin extends Authenticatable implements JWTSubject
{
    protected $table = 'admins';

    protected $guarded = [];

    public function getJWTIdentifier(): int|string
    {
        return $this->getKey();
    }

    /**
     * @return array<string, mixed>
     */
    public function getJWTCustomClaims(): array
    {
        return ['role' => 'admin'];
    }
}
