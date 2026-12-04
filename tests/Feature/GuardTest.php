<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Facades\JwtAuth;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use Illuminate\Support\Facades\Route;

class GuardTest extends TestCase
{
    public function test_guard_authenticates_a_valid_access_token(): void
    {
        $user = $this->makeUser();
        $pair = JwtAuth::fromUser($user);

        $guard = $this->app['auth']->guard('api');

        $this->assertTrue($guard->validate(['token' => $pair->accessToken]));
        $this->assertTrue($guard->check());
        $this->assertSame((string) $user->getKey(), (string) $guard->id());
    }

    public function test_guard_reads_the_bearer_token_from_the_request(): void
    {
        $user = $this->makeUser();
        $pair = JwtAuth::fromUser($user);

        $this->app['request']->headers->set('Authorization', 'Bearer '.$pair->accessToken);

        $guard = $this->app['auth']->guard('api');

        $this->assertNotNull($guard->user());
        $this->assertSame((string) $user->getKey(), (string) $guard->user()->getKey());
    }

    public function test_guard_rejects_a_refresh_token(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        $guard = $this->app['auth']->guard('api');

        $this->assertFalse($guard->validate(['token' => $pair->refreshToken]));
        $this->assertFalse($guard->check());
    }

    public function test_guard_rejects_a_tampered_token(): void
    {
        $pair = JwtAuth::fromUser($this->makeUser());

        $guard = $this->app['auth']->guard('api');

        $this->assertFalse($guard->validate(['token' => $pair->accessToken.'x']));
    }

    public function test_guard_attempt_returns_tokens_or_false(): void
    {
        $this->makeUser(['email' => 'login@example.com']);

        $guard = $this->app['auth']->guard('api');

        $tokens = $guard->attempt(['email' => 'login@example.com', 'password' => 'secret']);

        $this->assertIsArray($tokens);
        $this->assertArrayHasKey('access_token', $tokens);
        $this->assertArrayHasKey('refresh_token', $tokens);
        $this->assertArrayHasKey('expires_in', $tokens);
        $this->assertArrayHasKey('refresh_expires_in', $tokens);

        $this->assertFalse($guard->attempt(['email' => 'login@example.com', 'password' => 'wrong']));
    }

    public function test_guard_attempt_supports_other_credential_fields(): void
    {
        $this->makeUser(['phone' => '13800000000']);

        $tokens = $this->app['auth']->guard('api')->attempt([
            'phone' => '13800000000',
            'password' => 'secret',
        ]);

        $this->assertIsArray($tokens);
    }

    public function test_guard_login_authenticates_a_model_directly(): void
    {
        $user = $this->makeUser();

        $guard = $this->app['auth']->guard('api');
        $tokens = $guard->login($user);

        $this->assertIsArray($tokens);
        $this->assertArrayHasKey('access_token', $tokens);
        $this->assertArrayHasKey('refresh_token', $tokens);
        $this->assertSame((string) $user->getKey(), (string) $guard->id());
        $this->assertTrue($guard->validate(['token' => $tokens['access_token']]));
    }

    public function test_auth_middleware_rejects_requests_without_a_token(): void
    {
        Route::middleware('auth:api')->get('/protected', fn () => ['ok' => true]);

        $this->getJson('/protected')->assertUnauthorized();
    }

    public function test_auth_middleware_accepts_a_valid_access_token(): void
    {
        Route::middleware('auth:api')->get('/protected', fn () => [
            'id' => request()->user()->getKey(),
        ]);

        $user = $this->makeUser();
        $pair = JwtAuth::fromUser($user);

        $this->withHeader('Authorization', 'Bearer '.$pair->accessToken)
            ->getJson('/protected')
            ->assertOk()
            ->assertJson(['id' => $user->getKey()]);
    }
}
