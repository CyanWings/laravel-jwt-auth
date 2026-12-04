<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Contracts;

use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;

interface RefreshTokenRepository
{
    public function create(RefreshTokenRecord $record): void;

    public function find(string $jti): ?RefreshTokenRecord;

    /**
     * Atomically mark a refresh token as consumed.
     *
     * Returns false when the token was already consumed or revoked, which the
     * caller must treat as a reuse attempt.
     */
    public function consume(string $jti, ?string $replacedByJti = null): bool;

    public function revokeFamily(string $familyId): void;

    public function revoke(string $jti): void;

    public function revokeAllFor(string $authenticatableType, int|string $authenticatableId): void;

    /**
     * Revoke every refresh token of a user for a single guard only.
     */
    public function revokeAllForGuard(string $authenticatableType, int|string $authenticatableId, string $guard): void;

    /**
     * Whether the token family is still active (not revoked and not expired).
     */
    public function isFamilyActive(string $familyId): bool;

    /**
     * Atomically consume the old refresh token and persist its replacement.
     *
     * Returns false when the old token was already consumed or revoked, which
     * the caller must treat as a concurrent refresh / reuse attempt.
     */
    public function rotate(string $oldJti, RefreshTokenRecord $replacement): bool;

    /**
     * Remove expired records. Redis relies on TTL and returns 0.
     *
     * @param int $olderThanDays Only remove records that expired at least this many days ago.
     * @param int $chunk         Number of records deleted per batch.
     */
    public function prune(int $olderThanDays = 0, int $chunk = 1000): int;
}
