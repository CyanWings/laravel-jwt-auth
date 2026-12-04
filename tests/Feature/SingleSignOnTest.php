<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Exceptions\JwtAuthException;
use CyanWings\LaravelJwtAuth\Tests\TestCase;
use CyanWings\LaravelJwtAuth\TokenService;

class SingleSignOnTest extends TestCase
{
    public function test_previous_sessions_are_kept_when_single_sign_on_is_disabled(): void
    {
        $user = $this->makeUser();

        $first = $this->app['auth']->guard('api')->login($user);
        $this->app['auth']->guard('api')->login($user);

        $this->assertTrue($this->app['auth']->guard('api')->validate(['token' => $first['access_token']]));
    }

    public function test_single_sign_on_kicks_only_the_same_guard(): void
    {
        $this->app['config']->set('jwt-auth.single_sign_on', [
            'enabled' => true,
            'guards' => 'api,app',
        ]);

        $this->app->forgetInstance(TokenService::class);

        $user = $this->makeUser();

        $appSession = $this->app['auth']->guard('app')->login($user);
        $firstApi = $this->app['auth']->guard('api')->login($user);
        $secondApi = $this->app['auth']->guard('api')->login($user);

        $apiGuard = $this->app['auth']->guard('api');

        $this->assertFalse($apiGuard->validate(['token' => $firstApi['access_token']]));
        $this->assertTrue($apiGuard->validate(['token' => $secondApi['access_token']]));

        $this->assertTrue($this->app['auth']->guard('app')->validate(['token' => $appSession['access_token']]));
    }

    public function test_single_sign_on_revokes_the_previous_refresh_token(): void
    {
        $this->app['config']->set('jwt-auth.single_sign_on', [
            'enabled' => true,
            'guards' => 'api',
        ]);

        $this->app->forgetInstance(TokenService::class);

        $user = $this->makeUser();

        $first = $this->app['auth']->guard('api')->login($user);
        $this->app['auth']->guard('api')->login($user);

        $tokens = $this->app->make(TokenService::class);

        try {
            $tokens->refresh($first['refresh_token']);
            $this->fail('Expected the previous refresh token to be revoked.');
        } catch (JwtAuthException) {
            // expected
        }

        $this->addToAssertionCount(1);
    }
}
