<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth;

use CyanWings\LaravelJwtAuth\Console\GenerateSecretsCommand;
use CyanWings\LaravelJwtAuth\Console\PruneCommand;
use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Guards\JwtGuard;
use CyanWings\LaravelJwtAuth\Repositories\DatabaseRefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Repositories\RedisRefreshTokenRepository;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\DatabaseManager;
use Illuminate\Http\Request;
use Illuminate\Redis\RedisManager;
use Illuminate\Support\ServiceProvider;

class JwtAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(RefreshTokenRepository::class, function (Application $app): RefreshTokenRepository {
            return $this->makeRepository($app);
        });

        $this->app->singleton(TokenService::class, function (Application $app): TokenService {
            $config = $this->config($app)->get('jwt-auth');

            if (! is_array($config)) {
                throw new ConfigurationException(
                    'The jwt-auth config is missing. Run: php artisan vendor:publish --tag=jwt-auth',
                );
            }

            /** @var array<string, mixed> $config */
            return new TokenService($config, $app->make(RefreshTokenRepository::class));
        });

        $this->app->singleton(JwtAuthManager::class, function (Application $app): JwtAuthManager {
            return new JwtAuthManager(
                $this->auth($app),
                $app->make(TokenService::class),
                $this->config($app),
            );
        });

        $this->app->alias(JwtAuthManager::class, 'jwt-auth');
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/jwt-auth.php' => config_path('jwt-auth.php'),
        ], ['jwt-auth', 'jwt-auth-config']);

        $this->publishes([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], ['jwt-auth', 'jwt-auth-migrations']);

        $this->registerGuard();

        if ($this->app->runningInConsole()) {
            $this->commands([
                GenerateSecretsCommand::class,
                PruneCommand::class,
            ]);
        }
    }

    private function registerGuard(): void
    {
        $auth = $this->auth($this->app);
        $config = $this->config($this->app);

        $auth->extend('jwt', function (Application $app, string $name, array $guardConfig) use ($auth, $config): JwtGuard {
            $providerName = $guardConfig['provider'] ?? $config->get('auth.defaults.provider');

            if (! is_string($providerName) || $providerName === '') {
                throw new ConfigurationException(sprintf('The [%s] guard has no configured provider.', $name));
            }

            $provider = $auth->createUserProvider($providerName);

            if ($provider === null) {
                throw new ConfigurationException(sprintf('Unable to resolve the user provider for the [%s] jwt guard.', $name));
            }

            return new JwtGuard($provider, $providerName, $name, $app->make(Request::class), $app->make(TokenService::class));
        });
    }

    private function makeRepository(Application $app): RefreshTokenRepository
    {
        /** @var array<string, mixed> $storage */
        $storage = $this->config($app)->get('jwt-auth.storage', []);
        $driver = $storage['driver'] ?? 'database';

        return match ($driver) {
            'database' => new DatabaseRefreshTokenRepository(
                $app->make(DatabaseManager::class),
                $storage['table'] ?? 'refresh_tokens',
                $storage['connection'] ?? null,
            ),
            'redis' => new RedisRefreshTokenRepository(
                $this->redis($app)->connection($storage['redis_connection'] ?? null),
                $storage['prefix'] ?? 'jwt_auth:',
                max(1, (int) $this->config($app)->get('jwt-auth.refresh.ttl', 1209600)),
            ),
            default => throw new ConfigurationException(sprintf('Unsupported refresh token storage driver [%s].', (string) $driver)),
        };
    }

    private function config(Application $app): ConfigRepository
    {
        return $app->make('config');
    }

    private function auth(Application $app): AuthManager
    {
        return $app->make('auth');
    }

    private function redis(Application $app): RedisManager
    {
        return $app->make(RedisManager::class);
    }
}
