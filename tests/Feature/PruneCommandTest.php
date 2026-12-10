<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use CyanWings\LaravelJwtAuth\Tests\TestCase;

class PruneCommandTest extends TestCase
{
    public function test_it_deletes_expired_records(): void
    {
        $repository = $this->app->make(RefreshTokenRepository::class);

        $this->createRecord($repository, 'expired', time() - 3600);
        $this->createRecord($repository, 'valid', time() + 3600);

        $this->artisan('jwt-auth:prune')->assertSuccessful();

        $this->assertNull($repository->find('expired-family', 'expired'));
        $this->assertNotNull($repository->find('valid-family', 'valid'));
    }

    public function test_it_respects_the_days_option(): void
    {
        $repository = $this->app->make(RefreshTokenRepository::class);

        $this->createRecord($repository, 'expired-3d', time() - 3 * 86400);
        $this->createRecord($repository, 'expired-10d', time() - 10 * 86400);

        $this->artisan('jwt-auth:prune', ['--days' => 7])->assertSuccessful();

        $this->assertNotNull($repository->find('expired-3d-family', 'expired-3d'));
        $this->assertNull($repository->find('expired-10d-family', 'expired-10d'));
    }

    public function test_redis_driver_does_not_prune(): void
    {
        $this->app['config']->set('jwt-auth.storage.driver', 'redis');
        $this->app->forgetInstance(RefreshTokenRepository::class);

        $this->artisan('jwt-auth:prune')->assertSuccessful();
    }

    public function test_it_fails_when_config_is_missing(): void
    {
        $this->app['config']->set('jwt-auth', null);

        $this->artisan('jwt-auth:prune')->assertExitCode(1);
    }

    private function createRecord(RefreshTokenRepository $repository, string $jti, int $expiresAt): void
    {
        $repository->create(new RefreshTokenRecord(
            jti: $jti,
            familyId: $jti.'-family',
            tokenHash: hash('sha256', $jti),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: $expiresAt - 3600,
            expiresAt: $expiresAt,
        ));
    }
}
