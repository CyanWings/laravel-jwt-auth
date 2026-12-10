<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Tests\TestCase;
use CyanWings\LaravelJwtAuth\TokenService;

class RevocationGuardTest extends TestCase
{
    public function test_listed_guards_reject_access_after_revocation(): void
    {
        $this->app['config']->set('jwt-auth.access.revocation_guards', 'api');
        $this->app->forgetInstance(TokenService::class);

        $user = $this->makeUser();

        $api = $this->app['auth']->guard('api')->login($user);
        $app = $this->app['auth']->guard('app')->login($user);

        $this->app->make(TokenService::class)->revokeAll($user);

        $this->assertFalse($this->app['auth']->guard('api')->validate(['token' => $api['access_token']]));
        $this->assertTrue($this->app['auth']->guard('app')->validate(['token' => $app['access_token']]));
    }

    public function test_unlisted_guards_stay_stateless(): void
    {
        $user = $this->makeUser();
        $api = $this->app['auth']->guard('api')->login($user);

        $this->app->make(TokenService::class)->revokeAll($user);

        $this->assertTrue($this->app['auth']->guard('api')->validate(['token' => $api['access_token']]));
    }

    public function test_sso_guards_are_checked_without_an_explicit_revocation_list(): void
    {
        $this->app['config']->set('jwt-auth.single_sign_on', ['enabled' => true, 'guards' => 'api']);
        $this->app->forgetInstance(TokenService::class);

        $user = $this->makeUser();
        $api = $this->app['auth']->guard('api')->login($user);

        $this->app->make(TokenService::class)->revokeAll($user);

        $this->assertFalse($this->app['auth']->guard('api')->validate(['token' => $api['access_token']]));
    }
}
