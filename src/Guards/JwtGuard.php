<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Guards;

use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Exceptions\JwtAuthException;
use CyanWings\LaravelJwtAuth\TokenService;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;

class JwtGuard implements Guard
{
    use GuardHelpers;

    public function __construct(
        UserProvider $provider,
        private readonly string $providerName,
        private readonly string $guardName,
        private readonly Request $request,
        private readonly TokenService $tokens,
    ) {
        $this->provider = $provider;
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null) {
            return $this->user;
        }

        $token = $this->request->bearerToken();

        if ($token === null || $token === '') {
            return null;
        }

        return $this->user = $this->resolveUser($token);
    }

    /**
     * Attempt to authenticate using credentials and issue a token pair.
     *
     * Returns false on invalid credentials, otherwise an array with
     * access_token, refresh_token and their lifetimes.
     *
     * @param array<string, mixed> $credentials
     * @return array{token_type: string, access_token: string, expires_in: int, refresh_token: string, refresh_expires_in: int}|false
     */
    public function attempt(array $credentials = []): array|false
    {
        $user = $this->provider->retrieveByCredentials($credentials);

        if ($user === null || ! $this->provider->validateCredentials($user, $credentials)) {
            return false;
        }

        if (! $user instanceof JWTSubject) {
            throw new ConfigurationException(sprintf(
                'The [%s] model must implement [%s] to receive JWT tokens.',
                $user::class,
                JWTSubject::class,
            ));
        }

        $tokens = $this->tokens->issueForUser($user, $this->providerName, $this->guardName);

        $this->setUser($user);

        return $tokens->toArray();
    }

    /**
     * Log an already-resolved model into the guard and issue a token pair.
     *
     * The model must belong to the guard's provider (e.g. a User cannot be
     * logged into the admin guard).
     *
     * @return array{token_type: string, access_token: string, expires_in: int, refresh_token: string, refresh_expires_in: int}
     */
    public function login(JWTSubject $user): array
    {
        $this->ensureBelongsToProvider($user);

        $tokens = $this->tokens->issueForUser($user, $this->providerName, $this->guardName);

        $this->setUser($user);

        return $tokens->toArray();
    }

    private function ensureBelongsToProvider(JWTSubject $user): void
    {
        if ($this->provider instanceof EloquentUserProvider) {
            $model = ltrim($this->provider->getModel(), '\\');

            if (! $user instanceof $model) {
                throw new ConfigurationException(sprintf(
                    'The [%s] model cannot be logged into this guard, which uses [%s].',
                    $user::class,
                    $model,
                ));
            }

            return;
        }

        if ($this->provider->retrieveById($user->getAuthIdentifier()) === null) {
            throw new ConfigurationException(sprintf(
                'The [%s] model cannot be resolved by this guard\'s provider.',
                $user::class,
            ));
        }
    }

    /**
     * @param array<string, mixed> $credentials
     */
    public function validate(array $credentials = []): bool
    {
        $token = $credentials['token'] ?? $this->request->bearerToken();

        if (! is_string($token) || $token === '') {
            return false;
        }

        $user = $this->resolveUser($token);

        if ($user === null) {
            return false;
        }

        $this->setUser($user);

        return true;
    }

    private function resolveUser(string $token): ?Authenticatable
    {
        try {
            $claims = $this->tokens->parseAccess($token);
        } catch (JwtAuthException) {
            return null;
        }

        if ($claims->provider !== $this->providerName) {
            return null;
        }

        if ($claims->guard !== $this->guardName) {
            return null;
        }

        if ($this->tokens->shouldCheckRevocation($this->guardName)
            && ($claims->familyId === null || ! $this->tokens->isFamilyActive($claims->familyId))) {
            return null;
        }

        return $this->provider->retrieveById($claims->subject);
    }
}
