<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Support;

final readonly class RefreshTokenRecord
{
    /**
     * @param array<string, mixed> $customClaims
     */
    public function __construct(
        public string $jti,
        public string $familyId,
        public string $tokenHash,
        public ?string $authenticatableType,
        public int|string|null $authenticatableId,
        public int $issuedAt,
        public int $expiresAt,
        public ?int $usedAt = null,
        public ?int $revokedAt = null,
        public ?string $parentJti = null,
        public ?string $replacedByJti = null,
        public ?string $ip = null,
        public ?string $userAgent = null,
        public ?string $provider = null,
        public ?string $guard = null,
        public array $customClaims = [],
    ) {
    }

    public function isUsed(): bool
    {
        return $this->usedAt !== null;
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt !== null;
    }

    public function isExpired(?int $now = null): bool
    {
        return $this->expiresAt <= ($now ?? time());
    }
}
