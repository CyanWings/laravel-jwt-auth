<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Repositories\RedisRefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use Throwable;

class RedisRepositoryTest extends TestCase
{
    public function test_refresh_token_lifecycle(): void
    {
        try {
            $redis = $this->app['redis']->connection();
            $redis->ping();
        } catch (Throwable $e) {
            $this->markTestSkipped('Redis is not available: '.$e->getMessage());
        }

        $repository = new RedisRefreshTokenRepository($redis, 'test:'.uniqid().':', 120);

        $record = new RefreshTokenRecord(
            jti: 'jti-1',
            familyId: 'family-1',
            tokenHash: hash('sha256', 'token'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
        );

        $repository->create($record);

        $found = $repository->find('jti-1');
        $this->assertNotNull($found);
        $this->assertSame('family-1', $found->familyId);
        $this->assertFalse($found->isUsed());

        $this->assertTrue($repository->consume('jti-1'));
        $this->assertFalse($repository->consume('jti-1'));

        $consumed = $repository->find('jti-1');
        $this->assertNotNull($consumed);
        $this->assertTrue($consumed->isUsed());

        $repository->revokeFamily('family-1');

        $revoked = $repository->find('jti-1');
        $this->assertNotNull($revoked);
        $this->assertTrue($revoked->isRevoked());

        $repository->revokeAllFor('user', 1);
    }

    public function test_rotate_atomically_consumes_the_old_token_and_writes_the_new_one(): void
    {
        try {
            $redis = $this->app['redis']->connection();
            $redis->ping();
        } catch (Throwable $e) {
            $this->markTestSkipped('Redis is not available: '.$e->getMessage());
        }

        $repository = new RedisRefreshTokenRepository($redis, 'test:'.uniqid().':', 120);

        $old = new RefreshTokenRecord(
            jti: 'old',
            familyId: 'family-1',
            tokenHash: hash('sha256', 'old-token'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
        );

        $repository->create($old);

        $new = new RefreshTokenRecord(
            jti: 'new',
            familyId: 'family-1',
            tokenHash: hash('sha256', 'new-token'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
            parentJti: 'old',
        );

        $this->assertTrue($repository->rotate('old', $new));
        $this->assertFalse($repository->rotate('old', $new));

        $oldRecord = $repository->find('old');
        $this->assertNotNull($oldRecord);
        $this->assertTrue($oldRecord->isUsed());
        $this->assertSame('new', $oldRecord->replacedByJti);

        $this->assertNotNull($repository->find('new'));
    }

    public function test_guard_index_and_family_activity(): void
    {
        try {
            $redis = $this->app['redis']->connection();
            $redis->ping();
        } catch (Throwable $e) {
            $this->markTestSkipped('Redis is not available: '.$e->getMessage());
        }

        $repository = new RedisRefreshTokenRepository($redis, 'test:'.uniqid().':', 120);

        $old = new RefreshTokenRecord(
            jti: 'guard-old',
            familyId: 'guard-family',
            tokenHash: hash('sha256', 'old'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
            guard: 'api',
        );

        $repository->create($old);
        $this->assertTrue($repository->isFamilyActive('guard-family'));

        $new = new RefreshTokenRecord(
            jti: 'guard-new',
            familyId: 'guard-family',
            tokenHash: hash('sha256', 'new'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
            parentJti: 'guard-old',
            guard: 'api',
        );

        $this->assertTrue($repository->rotate('guard-old', $new));
        $this->assertTrue($repository->isFamilyActive('guard-family'));

        $repository->revokeAllForGuard('user', 1, 'api');

        $this->assertFalse($repository->isFamilyActive('guard-family'));

        $other = new RefreshTokenRecord(
            jti: 'all-old',
            familyId: 'all-family',
            tokenHash: hash('sha256', 'all'),
            authenticatableType: 'user',
            authenticatableId: 1,
            issuedAt: time(),
            expiresAt: time() + 60,
            guard: 'web',
        );

        $repository->create($other);
        $this->assertTrue($repository->isFamilyActive('all-family'));

        $repository->revokeAllFor('user', 1);

        $this->assertFalse($repository->isFamilyActive('all-family'));
    }
}
