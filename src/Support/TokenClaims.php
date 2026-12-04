<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Support;

final readonly class TokenClaims
{
    /**
     * @param array<string, mixed> $raw
     */
    public function __construct(
        public string $subject,
        public string $jti,
        public TokenType $type,
        public string $provider,
        public ?string $guard,
        public ?string $familyId,
        public int $issuedAt,
        public int $expiresAt,
        public array $raw = [],
    ) {
    }
}
