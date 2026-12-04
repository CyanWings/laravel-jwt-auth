<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Exceptions\JwtAuthException;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use CyanWings\LaravelJwtAuth\TokenService;
use Throwable;

class RedisDualTokenTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('jwt-auth.storage.driver', 'redis');
        $app['config']->set('jwt-auth.storage.prefix', 'test:'.uniqid().':');
        $app['config']->set('jwt-auth.refresh.ttl', 120);
    }

    public function test_rotation_and_grace_replay_on_redis(): void
    {
        try {
            $tokens = $this->app->make(TokenService::class);
            $first = $tokens->issueForUser($this->makeUser());
        } catch (Throwable $e) {
            $this->markTestSkipped('Redis is not available: '.$e->getMessage());
        }

        $second = $tokens->refresh($first->refreshToken);
        $replay = $tokens->refresh($first->refreshToken);

        $this->assertNotSame($first->refreshToken, $second->refreshToken);
        $this->assertSame($second->refreshToken, $replay->refreshToken);

        $tokens->revoke($second->refreshToken);

        $this->expectException(JwtAuthException::class);

        $tokens->refresh($second->refreshToken);
    }
}
