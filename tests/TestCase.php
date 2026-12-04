<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests;

use CyanWings\LaravelJwtAuth\Facades\JwtAuth;
use CyanWings\LaravelJwtAuth\JwtAuthServiceProvider;
use CyanWings\LaravelJwtAuth\Tests\Models\Admin;
use CyanWings\LaravelJwtAuth\Tests\Models\Order;
use CyanWings\LaravelJwtAuth\Tests\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Orchestra\Testbench\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    use RefreshDatabase;

    /**
     * @param \Illuminate\Foundation\Application $app
     * @return array<int, class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [JwtAuthServiceProvider::class];
    }

    /**
     * @param \Illuminate\Foundation\Application $app
     * @return array<string, class-string>
     */
    protected function getPackageAliases($app): array
    {
        return ['JwtAuth' => JwtAuth::class];
    }

    /**
     * @param \Illuminate\Foundation\Application $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);

        $app['config']->set('jwt-auth.access.secret', str_repeat('a', 64));
        $app['config']->set('jwt-auth.refresh.secret', str_repeat('b', 64));
        $app['config']->set('jwt-auth.refresh.reuse_grace_ttl', 10);
        $app['config']->set('jwt-auth.provider', 'users');
        $app['config']->set('jwt-auth.guard', 'api');
        $app['config']->set('jwt-auth.storage.driver', 'database');

        $app['config']->set('auth.guards.api', [
            'driver' => 'jwt',
            'provider' => 'users',
        ]);

        $app['config']->set('auth.guards.app', [
            'driver' => 'jwt',
            'provider' => 'users',
        ]);

        $app['config']->set('auth.guards.admin', [
            'driver' => 'jwt',
            'provider' => 'admins',
        ]);

        $app['config']->set('auth.guards.order', [
            'driver' => 'jwt',
            'provider' => 'orders',
        ]);

        $app['config']->set('auth.providers.users', [
            'driver' => 'eloquent',
            'model' => User::class,
        ]);

        $app['config']->set('auth.providers.admins', [
            'driver' => 'eloquent',
            'model' => Admin::class,
        ]);

        $app['config']->set('auth.providers.orders', [
            'driver' => 'eloquent',
            'model' => Order::class,
        ]);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
        $this->loadMigrationsFrom(__DIR__.'/database/migrations');
    }

    /**
     * @param array<string, mixed> $attributes
     */
    protected function makeUser(array $attributes = []): User
    {
        return User::query()->create(array_merge([
            'name' => 'Test User',
            'email' => uniqid('user', true).'@example.com',
            'password' => bcrypt('secret'),
        ], $attributes));
    }

    /**
     * @param array<string, mixed> $attributes
     */
    protected function makeAdmin(array $attributes = []): Admin
    {
        return Admin::query()->create(array_merge([
            'name' => 'Test Admin',
            'email' => uniqid('admin', true).'@example.com',
            'password' => bcrypt('secret'),
        ], $attributes));
    }

    /**
     * @param array<string, mixed> $attributes
     */
    protected function makeOrder(array $attributes = []): Order
    {
        return Order::query()->create(array_merge([
            'name' => 'Test Order',
            'email' => uniqid('order', true).'@example.com',
            'password' => bcrypt('secret'),
        ], $attributes));
    }
}
