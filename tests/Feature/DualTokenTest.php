<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Exceptions\InvalidTokenException;
use CyanWings\LaravelJwtAuth\Exceptions\JwtAuthException;
use CyanWings\LaravelJwtAuth\Exceptions\RefreshTokenReusedException;
use CyanWings\LaravelJwtAuth\Facades\JwtAuth;
use CyanWings\LaravelJwtAuth\Tests\Support\FailingDatabaseRepository;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use CyanWings\LaravelJwtAuth\TokenService;
use Illuminate\Database\DatabaseManager;
use RuntimeException;

class DualTokenTest extends TestCase
{
    public function test_it_issues_an_access_and_refresh_token(): void
    {
        $user = $this->makeUser();

        $pair = JwtAuth::fromUser($user);

        $this->assertNotEmpty($pair->accessToken);
        $this->assertNotEmpty($pair->refreshToken);
        $this->assertNotSame($pair->accessToken, $pair->refreshToken);
        $this->assertSame(900, $pair->accessExpiresIn);
    }

    public function test_tokens_carry_the_token_use_claim(): void
    {
        $tokens = $this->app->make(TokenService::class);
        $pair = $tokens->issueForUser($this->makeUser());

        $claims = $tokens->parseAccess($pair->accessToken);

        $this->assertSame('access', $claims->raw['token_use']);
        $this->assertArrayNotHasKey('typ', $claims->raw);
    }

    public function test_access_token_is_not_accepted_by_the_refresh_endpoint(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        $this->expectException(JwtAuthException::class);

        JwtAuth::refresh($pair->accessToken);
    }

    public function test_refresh_token_cannot_be_used_as_an_access_token(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        $this->expectException(JwtAuthException::class);

        $this->app->make(TokenService::class)->parseAccess($pair->refreshToken);
    }

    public function test_refresh_rotates_the_token(): void
    {
        $user = $this->makeUser();

        $first = JwtAuth::fromUser($user);
        $second = JwtAuth::refresh($first->refreshToken);

        $this->assertNotSame($first->refreshToken, $second->refreshToken);
        $this->assertNotSame($first->accessToken, $second->accessToken);
    }

    public function test_replaying_a_rotated_token_within_grace_returns_the_same_refresh_token(): void
    {
        $user = $this->makeUser();

        $first = JwtAuth::fromUser($user);
        $second = JwtAuth::refresh($first->refreshToken);

        $replay = JwtAuth::refresh($first->refreshToken);

        $this->assertSame($second->refreshToken, $replay->refreshToken);
        $this->assertNotSame($first->refreshToken, $replay->refreshToken);
    }

    public function test_replaying_after_the_grace_window_revokes_the_family(): void
    {
        $this->app['config']->set('jwt-auth.refresh.reuse_grace_ttl', 0);
        $this->app->forgetInstance(TokenService::class);

        $tokens = $this->app->make(TokenService::class);
        $user = $this->makeUser();

        $first = $tokens->issueForUser($user);
        $second = $tokens->refresh($first->refreshToken);

        try {
            $tokens->refresh($first->refreshToken);
            $this->fail('Expected reuse after the grace window to be rejected.');
        } catch (RefreshTokenReusedException) {
            // expected
        }

        $this->expectException(RefreshTokenReusedException::class);

        $tokens->refresh($second->refreshToken);
    }

    public function test_revoked_refresh_token_cannot_be_refreshed(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        JwtAuth::revoke($pair->refreshToken);

        $this->expectException(RefreshTokenReusedException::class);

        JwtAuth::refresh($pair->refreshToken);
    }

    public function test_revoke_all_invalidates_every_session(): void
    {
        $user = $this->makeUser();

        $first = JwtAuth::fromUser($user);
        $second = JwtAuth::fromUser($user);

        JwtAuth::revokeAll($user);

        foreach ([$first, $second] as $pair) {
            try {
                JwtAuth::refresh($pair->refreshToken);
                $this->fail('Expected a revoked refresh token to be rejected.');
            } catch (JwtAuthException) {
                // expected
            }
        }

        $this->addToAssertionCount(1);
    }

    public function test_a_tampered_token_is_rejected(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        $this->expectException(InvalidTokenException::class);

        JwtAuth::refresh($pair->refreshToken.'tampered');
    }

    public function test_it_requires_the_published_config(): void
    {
        $this->app['config']->set('jwt-auth', null);
        $this->app->forgetInstance(TokenService::class);

        $this->expectException(ConfigurationException::class);

        $this->app->make(TokenService::class);
    }

    public function test_ttl_is_configurable(): void
    {
        $this->app['config']->set('jwt-auth.access.ttl', 120);
        $this->app['config']->set('jwt-auth.refresh.ttl', 240);
        $this->app->forgetInstance(TokenService::class);

        $pair = $this->app->make(TokenService::class)->issueForUser($this->makeUser(), 'users');

        $this->assertSame(120, $pair->accessExpiresIn);
        $this->assertSame(240, $pair->refreshExpiresIn);
    }

    public function test_attempt_validates_credentials(): void
    {
        $this->makeUser(['email' => 'login@example.com']);

        $pair = JwtAuth::attempt(['email' => 'login@example.com', 'password' => 'secret']);
        $this->assertNotNull($pair);

        $this->assertNull(JwtAuth::attempt(['email' => 'login@example.com', 'password' => 'wrong']));
    }

    public function test_a_failed_rotation_rolls_back_and_keeps_the_old_token_valid(): void
    {
        $user = $this->makeUser();
        $pair = JwtAuth::fromUser($user);

        $real = $this->app->make(RefreshTokenRepository::class);
        $this->app->instance(RefreshTokenRepository::class, new FailingDatabaseRepository(
            $this->app->make(DatabaseManager::class),
            'refresh_tokens',
            null,
        ));
        $this->app->forgetInstance(TokenService::class);

        try {
            $this->app->make(TokenService::class)->refresh($pair->refreshToken);
            $this->fail('Expected the storage failure to propagate.');
        } catch (RuntimeException) {
            // expected
        }

        $this->app->instance(RefreshTokenRepository::class, $real);
        $this->app->forgetInstance(TokenService::class);

        $rotated = $this->app->make(TokenService::class)->refresh($pair->refreshToken);

        $this->assertNotSame($pair->refreshToken, $rotated->refreshToken);
    }
}
