<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Facades\JwtAuth;
use CyanWings\LaravelJwtAuth\JwtAuthManager;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use CyanWings\LaravelJwtAuth\TokenService;

class MultiGuardTest extends TestCase
{
    public function test_an_admin_token_is_rejected_by_the_user_guard(): void
    {
        $this->makeUser();
        $admin = $this->makeAdmin();

        $pair = JwtAuth::fromUser($admin, 'admin');

        $userGuard = $this->app['auth']->guard('api');
        $adminGuard = $this->app['auth']->guard('admin');

        $this->assertFalse($userGuard->validate(['token' => $pair->accessToken]));
        $this->assertTrue($adminGuard->validate(['token' => $pair->accessToken]));
    }

    public function test_attempt_resolves_the_provider_from_the_guard(): void
    {
        $this->makeUser(['email' => 'user@example.com']);
        $this->makeAdmin(['email' => 'admin@example.com']);

        $this->assertNotNull(JwtAuth::attempt(['email' => 'user@example.com', 'password' => 'secret']));
        $this->assertNull(JwtAuth::attempt(['email' => 'admin@example.com', 'password' => 'secret']));

        $this->assertNotNull(JwtAuth::attempt(['email' => 'admin@example.com', 'password' => 'secret'], 'admin'));
        $this->assertNull(JwtAuth::attempt(['email' => 'user@example.com', 'password' => 'secret'], 'admin'));
    }

    public function test_guard_attempt_uses_the_guard_provider(): void
    {
        $this->makeAdmin(['email' => 'admin@example.com']);

        $tokens = $this->app['auth']->guard('admin')->attempt([
            'email' => 'admin@example.com',
            'password' => 'secret',
        ]);

        $this->assertIsArray($tokens);

        $claims = $this->app->make(TokenService::class)->parseAccess($tokens['access_token']);

        $this->assertSame('admins', $claims->provider);
        $this->assertFalse($this->app['auth']->guard('api')->attempt([
            'email' => 'admin@example.com',
            'password' => 'secret',
        ]));
    }

    public function test_guard_login_enforces_the_provider_model(): void
    {
        $admin = $this->makeAdmin();

        $tokens = $this->app['auth']->guard('admin')->login($admin);

        $this->assertIsArray($tokens);

        $claims = $this->app->make(TokenService::class)->parseAccess($tokens['access_token']);
        $this->assertSame('admins', $claims->provider);

        $this->expectException(ConfigurationException::class);

        $this->app['auth']->guard('api')->login($admin);
    }

    public function test_any_guard_name_works(): void
    {
        $order = $this->makeOrder(['email' => 'order@example.com']);

        $pair = JwtAuth::fromUser($order, 'order');
        $claims = $this->app->make(TokenService::class)->parseAccess($pair->accessToken);

        $this->assertSame('orders', $claims->provider);

        $tokens = $this->app['auth']->guard('order')->attempt([
            'email' => 'order@example.com',
            'password' => 'secret',
        ]);

        $this->assertIsArray($tokens);
        $this->assertFalse($this->app['auth']->guard('api')->validate(['token' => $pair->accessToken]));
    }

    public function test_default_guard_falls_back_to_the_application_default(): void
    {
        $order = $this->makeOrder();

        $this->app['config']->set('jwt-auth.guard', null);
        $this->app['config']->set('auth.defaults.guard', 'order');
        $this->app->forgetInstance(JwtAuthManager::class);

        $pair = $this->app->make(JwtAuthManager::class)->fromUser($order);

        $claims = $this->app->make(TokenService::class)->parseAccess($pair->accessToken);

        $this->assertSame('orders', $claims->provider);
    }

    public function test_it_requires_a_jwt_default_guard(): void
    {
        $this->app['config']->set('jwt-auth.guard', null);
        $this->app['config']->set('auth.defaults.guard', 'web');
        $this->app->forgetInstance(JwtAuthManager::class);

        $this->expectException(ConfigurationException::class);

        $this->app->make(JwtAuthManager::class)->fromUser($this->makeUser());
    }

    public function test_passing_a_non_jwt_guard_is_rejected(): void
    {
        $this->app['config']->set('auth.guards.web', [
            'driver' => 'session',
            'provider' => 'users',
        ]);

        $this->expectException(ConfigurationException::class);

        JwtAuth::fromUser($this->makeUser(), 'web');
    }

    public function test_tokens_carry_the_provider_and_custom_claims(): void
    {
        $admin = $this->makeAdmin();
        $tokens = $this->app->make(TokenService::class);

        $pair = JwtAuth::fromUser($admin, 'admin');
        $claims = $tokens->parseAccess($pair->accessToken);

        $this->assertSame('admins', $claims->provider);
        $this->assertSame('admin', $claims->raw['role']);

        $rotated = $tokens->refresh($pair->refreshToken);
        $rotatedClaims = $tokens->parseAccess($rotated->accessToken);

        $this->assertSame('admins', $rotatedClaims->provider);
        $this->assertSame('admin', $rotatedClaims->raw['role']);
    }
}
