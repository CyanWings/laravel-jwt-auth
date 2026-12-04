<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth;

use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Support\TokenPair;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Config\Repository as ConfigRepository;

class JwtAuthManager
{
    public function __construct(
        private readonly AuthManager $auth,
        private readonly TokenService $tokens,
        private readonly ConfigRepository $config,
    ) {
    }

    /**
     * Validate credentials against the guard's provider and issue a token pair.
     *
     * @param array<string, mixed> $credentials
     */
    public function attempt(array $credentials, ?string $guard = null, ?string $ip = null, ?string $userAgent = null): ?TokenPair
    {
        $guardName = $guard ?? $this->defaultGuard();
        [$providerName, $provider] = $this->resolveProvider($guardName);

        $user = $provider->retrieveByCredentials($credentials);

        if ($user === null || ! $provider->validateCredentials($user, $credentials)) {
            return null;
        }

        if (! $user instanceof JWTSubject) {
            throw new ConfigurationException(sprintf(
                'The [%s] model must implement [%s] to receive JWT tokens.',
                $user::class,
                JWTSubject::class,
            ));
        }

        return $this->tokens->issueForUser($user, $providerName, $guardName, $ip, $userAgent);
    }

    public function fromUser(JWTSubject $user, ?string $guard = null, ?string $ip = null, ?string $userAgent = null): TokenPair
    {
        $guardName = $guard ?? $this->defaultGuard();
        [$providerName] = $this->resolveProvider($guardName);

        return $this->tokens->issueForUser($user, $providerName, $guardName, $ip, $userAgent);
    }

    public function refresh(string $refreshToken, ?string $ip = null, ?string $userAgent = null): TokenPair
    {
        return $this->tokens->refresh($refreshToken, $ip, $userAgent);
    }

    public function revoke(string $refreshToken): void
    {
        $this->tokens->revoke($refreshToken);
    }

    public function revokeAll(Authenticatable $user): void
    {
        $this->tokens->revokeAll($user);
    }

    /**
     * @return array{0: string, 1: UserProvider}
     */
    private function resolveProvider(string $guard): array
    {
        $driver = $this->config->get('auth.guards.'.$guard.'.driver');

        if ($driver !== 'jwt') {
            throw new ConfigurationException(sprintf(
                'The [%s] guard is not a jwt guard. Set "driver" => "jwt" in config/auth.php.',
                $guard,
            ));
        }

        $providerName = $this->config->get('auth.guards.'.$guard.'.provider');

        if (! is_string($providerName) || $providerName === '') {
            throw new ConfigurationException(sprintf(
                'The [%s] guard is not configured or has no provider in config/auth.php.',
                $guard,
            ));
        }

        $provider = $this->auth->createUserProvider($providerName);

        if ($provider === null) {
            throw new ConfigurationException(sprintf('Unable to resolve the [%s] user provider.', $providerName));
        }

        return [$providerName, $provider];
    }

    private function defaultGuard(): string
    {
        $guard = $this->config->get('jwt-auth.guard');

        if (is_string($guard) && $guard !== '') {
            return $guard;
        }

        $guard = $this->config->get('auth.defaults.guard');

        if (is_string($guard) && $guard !== ''
            && $this->config->get('auth.guards.'.$guard.'.driver') === 'jwt') {
            return $guard;
        }

        throw new ConfigurationException(
            'No default JWT guard is configured. Set JWT_AUTH_GUARD or pass a guard explicitly.',
        );
    }
}
