<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth;

use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Exceptions\ConfigurationException;
use CyanWings\LaravelJwtAuth\Exceptions\InvalidTokenException;
use CyanWings\LaravelJwtAuth\Exceptions\RefreshTokenReusedException;
use CyanWings\LaravelJwtAuth\Exceptions\TokenExpiredException;
use CyanWings\LaravelJwtAuth\Exceptions\TokenTypeMismatchException;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use CyanWings\LaravelJwtAuth\Support\TokenClaims;
use CyanWings\LaravelJwtAuth\Support\TokenPair;
use CyanWings\LaravelJwtAuth\Support\TokenType;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Str;
use Throwable;

class TokenService
{
    /**
     * @var array<int, string>|null
     */
    private ?array $singleSignOnGuards = null;

    /**
     * @var array<int, string>|null
     */
    private ?array $revocationGuards = null;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private readonly array $config,
        private readonly RefreshTokenRepository $repository,
    ) {
    }

    public function issueForUser(
        JWTSubject $user,
        ?string $provider = null,
        ?string $guard = null,
        ?string $ip = null,
        ?string $userAgent = null,
    ): TokenPair {
        return $this->issuePair(
            subject: (string) $user->getJWTIdentifier(),
            provider: $provider,
            guard: $guard,
            authenticatableType: $this->morphClass($user),
            authenticatableId: $user->getAuthIdentifier(),
            customClaims: $user->getJWTCustomClaims(),
            ip: $ip,
            userAgent: $userAgent,
        );
    }

    /**
     * @param array<string, mixed> $customClaims
     */
    public function issuePair(
        string $subject,
        ?string $provider = null,
        ?string $guard = null,
        ?string $authenticatableType = null,
        int|string|null $authenticatableId = null,
        ?string $familyId = null,
        ?string $parentJti = null,
        ?string $refreshJti = null,
        array $customClaims = [],
        ?string $ip = null,
        ?string $userAgent = null,
    ): TokenPair {
        if ($guard !== null
            && $authenticatableType !== null
            && $authenticatableId !== null
            && $this->isSingleSignOnGuard($guard)) {
            $revokeExisting = true;
        } else {
            $revokeExisting = false;
        }

        [$pair, $record] = $this->buildPair(
            subject: $subject,
            provider: $provider,
            guard: $guard,
            authenticatableType: $authenticatableType,
            authenticatableId: $authenticatableId,
            familyId: $familyId,
            parentJti: $parentJti,
            refreshJti: $refreshJti,
            customClaims: $customClaims,
            ip: $ip,
            userAgent: $userAgent,
        );

        if ($revokeExisting && $guard !== null && $authenticatableType !== null && $authenticatableId !== null) {
            $this->repository->revokeAllForGuard($authenticatableType, $authenticatableId, $guard);
        }

        $this->repository->create($record);

        return $pair;
    }

    /**
     * @param array<string, mixed> $customClaims
     * @return array{0: TokenPair, 1: RefreshTokenRecord}
     */
    private function buildPair(
        string $subject,
        ?string $provider,
        ?string $guard,
        ?string $authenticatableType,
        int|string|null $authenticatableId,
        ?string $familyId,
        ?string $parentJti,
        ?string $refreshJti,
        array $customClaims,
        ?string $ip,
        ?string $userAgent,
    ): array {
        $access = $this->config['access'] ?? [];
        $refresh = $this->config['refresh'] ?? [];

        $provider ??= $this->defaultProvider();

        $now = time();
        $accessTtl = max(1, (int) ($access['ttl'] ?? 900));
        $refreshTtl = max(1, (int) ($refresh['ttl'] ?? 1209600));

        $familyId ??= (string) Str::uuid();
        $refreshJti ??= (string) Str::uuid();

        $refreshToken = $this->encode(
            $this->claims($refresh, $subject, $refreshJti, TokenType::Refresh, $now, $refreshTtl, $familyId, $provider, $guard),
            $refresh,
        );

        $record = new RefreshTokenRecord(
            jti: $refreshJti,
            familyId: $familyId,
            tokenHash: $this->hash($refreshToken),
            authenticatableType: $authenticatableType,
            authenticatableId: $authenticatableId,
            issuedAt: $now,
            expiresAt: $now + $refreshTtl,
            parentJti: $parentJti,
            ip: $ip,
            userAgent: $userAgent,
            provider: $provider,
            guard: $guard,
            customClaims: $customClaims,
        );

        $accessToken = $this->encode(
            $this->claims($access, $subject, (string) Str::uuid(), TokenType::Access, $now, $accessTtl, $familyId, $provider, $guard, $customClaims),
            $access,
        );

        return [
            new TokenPair(
                accessToken: $accessToken,
                refreshToken: $refreshToken,
                accessExpiresIn: $accessTtl,
                refreshExpiresIn: $refreshTtl,
            ),
            $record,
        ];
    }

    public function refresh(string $refreshToken, ?string $ip = null, ?string $userAgent = null): TokenPair
    {
        $claims = $this->decode($refreshToken, $this->config['refresh'] ?? [], TokenType::Refresh);

        if ($claims->familyId === null) {
            throw new InvalidTokenException('Refresh token is missing its token family.');
        }

        $existing = $this->repository->find($claims->familyId, $claims->jti);

        if ($existing === null) {
            throw new InvalidTokenException('Refresh token is unknown.');
        }

        if (! hash_equals($existing->tokenHash, $this->hash($refreshToken))) {
            throw new InvalidTokenException('Refresh token does not match its stored fingerprint.');
        }

        if ($existing->isRevoked()) {
            throw new RefreshTokenReusedException('Refresh token has been revoked.');
        }

        if ($existing->isExpired()) {
            throw new TokenExpiredException('Refresh token has expired.');
        }

        if ($existing->isUsed()) {
            return $this->replayWithinGraceWindow($claims, $existing);
        }

        [$pair, $replacement] = $this->buildPair(
            subject: $claims->subject,
            provider: $existing->provider,
            guard: $existing->guard,
            authenticatableType: $existing->authenticatableType,
            authenticatableId: $existing->authenticatableId,
            familyId: $existing->familyId,
            parentJti: $existing->jti,
            refreshJti: (string) Str::uuid(),
            customClaims: $existing->customClaims,
            ip: $ip,
            userAgent: $userAgent,
        );

        if (! $this->repository->rotate($existing->jti, $replacement)) {
            $latest = $this->repository->find($existing->familyId, $existing->jti);

            if ($latest !== null && $latest->isUsed()) {
                return $this->replayWithinGraceWindow($claims, $latest);
            }

            $this->repository->revokeFamily($existing->familyId);

            throw new RefreshTokenReusedException('Refresh token reuse detected; the token family has been revoked.');
        }

        return $pair;
    }

    private function replayWithinGraceWindow(TokenClaims $claims, RefreshTokenRecord $record): TokenPair
    {
        $grace = (int) ($this->config['refresh']['reuse_grace_ttl'] ?? 0);

        if ($grace <= 0
            || $record->usedAt === null
            || $record->replacedByJti === null
            || (time() - $record->usedAt) > $grace) {
            $this->repository->revokeFamily($record->familyId);

            throw new RefreshTokenReusedException('Refresh token reuse detected; the token family has been revoked.');
        }

        $replacement = $this->repository->find($record->familyId, $record->replacedByJti);

        if ($replacement === null
            || $replacement->isUsed()
            || $replacement->isRevoked()
            || $replacement->isExpired()) {
            $this->repository->revokeFamily($record->familyId);

            throw new RefreshTokenReusedException('Refresh token reuse detected; the token family has been revoked.');
        }

        $refresh = $this->config['refresh'] ?? [];
        $refreshTtl = max(1, $replacement->expiresAt - $replacement->issuedAt);
        $provider = $replacement->provider ?? $this->defaultProvider();

        $refreshToken = $this->encode(
            $this->claims($refresh, $claims->subject, $replacement->jti, TokenType::Refresh, $replacement->issuedAt, $refreshTtl, $replacement->familyId, $provider, $replacement->guard),
            $refresh,
        );

        if (! hash_equals($replacement->tokenHash, $this->hash($refreshToken))) {
            $this->repository->revokeFamily($record->familyId);

            throw new InvalidTokenException('Unable to replay the rotated refresh token.');
        }

        $access = $this->config['access'] ?? [];
        $accessTtl = max(1, (int) ($access['ttl'] ?? 900));

        $accessToken = $this->encode(
            $this->claims($access, $claims->subject, (string) Str::uuid(), TokenType::Access, time(), $accessTtl, $replacement->familyId, $provider, $replacement->guard, $replacement->customClaims),
            $access,
        );

        return new TokenPair(
            accessToken: $accessToken,
            refreshToken: $refreshToken,
            accessExpiresIn: $accessTtl,
            refreshExpiresIn: $refreshTtl,
        );
    }

    public function parseAccess(string $token): TokenClaims
    {
        return $this->decode($token, $this->config['access'] ?? [], TokenType::Access);
    }

    public function revoke(string $refreshToken): void
    {
        $claims = $this->decode($refreshToken, $this->config['refresh'] ?? [], TokenType::Refresh);

        $this->repository->revokeFamily($claims->familyId ?? $claims->jti);
    }

    public function revokeAll(Authenticatable $user): void
    {
        $this->repository->revokeAllFor($this->morphClass($user), $user->getAuthIdentifier());
    }

    public function isSingleSignOnGuard(?string $guard): bool
    {
        if ($guard === null || $guard === '') {
            return false;
        }

        return in_array($guard, $this->singleSignOnGuards(), true);
    }

    public function shouldCheckRevocation(?string $guard): bool
    {
        if ($guard === null || $guard === '') {
            return false;
        }

        return $this->isSingleSignOnGuard($guard)
            || in_array($guard, $this->revocationGuards(), true);
    }

    /**
     * @return array<int, string>
     */
    private function singleSignOnGuards(): array
    {
        if ($this->singleSignOnGuards !== null) {
            return $this->singleSignOnGuards;
        }

        $config = $this->config['single_sign_on'] ?? [];

        if (! is_array($config) || empty($config['enabled'])) {
            return $this->singleSignOnGuards = [];
        }

        return $this->singleSignOnGuards = $this->parseGuardList($config['guards'] ?? '');
    }

    /**
     * @return array<int, string>
     */
    private function revocationGuards(): array
    {
        if ($this->revocationGuards !== null) {
            return $this->revocationGuards;
        }

        $access = $this->config['access'] ?? [];
        $guards = is_array($access) ? ($access['revocation_guards'] ?? '') : '';

        return $this->revocationGuards = $this->parseGuardList($guards);
    }

    /**
     * @return array<int, string>
     */
    private function parseGuardList(mixed $guards): array
    {
        if (is_string($guards)) {
            $guards = explode(',', $guards);
        }

        if (! is_array($guards)) {
            return [];
        }

        $names = [];

        foreach ($guards as $name) {
            if (is_string($name) && ($name = trim($name)) !== '') {
                $names[] = $name;
            }
        }

        return array_values(array_unique($names));
    }

    public function isFamilyActive(string $familyId): bool
    {
        return $this->repository->isFamilyActive($familyId);
    }

    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed> $customClaims
     * @return array<string, mixed>
     */
    private function claims(
        array $config,
        string $subject,
        string $jti,
        TokenType $type,
        int $now,
        int $ttl,
        ?string $familyId,
        string $provider,
        ?string $guard = null,
        array $customClaims = [],
    ): array {
        $claims = [
            'sub' => $subject,
            'jti' => $jti,
            'token_use' => $type->value,
            'provider' => $provider,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $ttl,
        ];

        if ($guard !== null) {
            $claims['guard'] = $guard;
        }

        if (! empty($config['issuer'])) {
            $claims['iss'] = $config['issuer'];
        }

        if ($familyId !== null) {
            $claims['fam'] = $familyId;
        }

        if ($customClaims !== []) {
            $claims = array_merge($customClaims, $claims);
        }

        return $claims;
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $config
     */
    private function encode(array $claims, array $config): string
    {
        return JWT::encode($claims, $this->secret($config), $this->algorithm($config));
    }

    /**
     * @param array<string, mixed> $config
     */
    private function decode(string $token, array $config, TokenType $expected): TokenClaims
    {
        $key = new Key($this->secret($config), $this->algorithm($config));

        $previousLeeway = JWT::$leeway;
        JWT::$leeway = (int) ($config['leeway'] ?? 0);

        try {
            $payload = JWT::decode($token, $key);
        } catch (ExpiredException $e) {
            throw new TokenExpiredException('Token has expired.', 0, $e);
        } catch (BeforeValidException $e) {
            throw new InvalidTokenException('Token is not valid yet.', 0, $e);
        } catch (Throwable $e) {
            throw new InvalidTokenException('Token is invalid.', 0, $e);
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        if (! isset($payload->token_use) || $payload->token_use !== $expected->value) {
            throw new TokenTypeMismatchException(sprintf('Expected a %s token.', $expected->value));
        }

        if (! isset($payload->sub, $payload->jti, $payload->provider, $payload->iat, $payload->exp)) {
            throw new InvalidTokenException('Token is missing required claims.');
        }

        return new TokenClaims(
            subject: (string) $payload->sub,
            jti: (string) $payload->jti,
            type: $expected,
            provider: (string) $payload->provider,
            guard: isset($payload->guard) ? (string) $payload->guard : null,
            familyId: isset($payload->fam) ? (string) $payload->fam : null,
            issuedAt: (int) $payload->iat,
            expiresAt: (int) $payload->exp,
            raw: (array) $payload,
        );
    }

    /**
     * @param array<string, mixed> $config
     */
    private function secret(array $config): string
    {
        $secret = $config['secret'] ?? null;

        if (! is_string($secret) || $secret === '') {
            throw new ConfigurationException('A JWT secret is not configured. Set JWT_ACCESS_SECRET and JWT_REFRESH_SECRET.');
        }

        $algorithm = $this->algorithm($config);
        $minimumBytes = (int) ((int) substr($algorithm, 2) / 8);

        if (strlen($secret) < $minimumBytes) {
            throw new ConfigurationException(sprintf(
                'The JWT secret is too short for %s; it must be at least %d bytes.',
                $algorithm,
                $minimumBytes,
            ));
        }

        return $secret;
    }

    /**
     * @param array<string, mixed> $config
     */
    private function algorithm(array $config): string
    {
        $algorithm = $config['algo'] ?? 'HS256';

        if (! in_array($algorithm, ['HS256', 'HS384', 'HS512'], true)) {
            throw new ConfigurationException(sprintf('Unsupported JWT algorithm [%s]. Only HMAC algorithms are allowed.', (string) $algorithm));
        }

        return $algorithm;
    }

    private function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    private function defaultProvider(): string
    {
        $provider = $this->config['provider'] ?? null;

        if (! is_string($provider) || $provider === '') {
            throw new ConfigurationException(
                'No default user provider is configured. Set JWT_AUTH_PROVIDER or pass a provider explicitly.',
            );
        }

        return $provider;
    }

    private function morphClass(Authenticatable $user): string
    {
        return method_exists($user, 'getMorphClass') ? $user->getMorphClass() : $user::class;
    }
}
