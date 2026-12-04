<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Repositories;

use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use stdClass;

class DatabaseRefreshTokenRepository implements RefreshTokenRepository
{
    public function __construct(
        private readonly DatabaseManager $db,
        private readonly string $table = 'refresh_tokens',
        private readonly ?string $connection = null,
    ) {
    }

    public function create(RefreshTokenRecord $record): void
    {
        $now = Carbon::now();

        $this->query()->insert([
            'jti' => $record->jti,
            'family_id' => $record->familyId,
            'token_hash' => $record->tokenHash,
            'authenticatable_type' => $record->authenticatableType,
            'authenticatable_id' => $record->authenticatableId,
            'provider' => $record->provider,
            'guard' => $record->guard,
            'custom_claims' => $record->customClaims === [] ? null : json_encode($record->customClaims, JSON_THROW_ON_ERROR),
            'parent_jti' => $record->parentJti,
            'replaced_by_jti' => null,
            'issued_at' => Carbon::createFromTimestamp($record->issuedAt),
            'expires_at' => Carbon::createFromTimestamp($record->expiresAt),
            'used_at' => null,
            'revoked_at' => null,
            'ip' => $record->ip,
            'user_agent' => $record->userAgent,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    public function find(string $jti): ?RefreshTokenRecord
    {
        $row = $this->query()->where('jti', $jti)->first();

        return $row instanceof stdClass ? $this->hydrate($row) : null;
    }

    public function consume(string $jti, ?string $replacedByJti = null): bool
    {
        $affected = $this->query()
            ->where('jti', $jti)
            ->whereNull('used_at')
            ->whereNull('revoked_at')
            ->update([
                'used_at' => Carbon::now(),
                'replaced_by_jti' => $replacedByJti,
                'updated_at' => Carbon::now(),
            ]);

        return $affected > 0;
    }

    public function revokeFamily(string $familyId): void
    {
        $this->query()
            ->where('family_id', $familyId)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => Carbon::now(),
                'updated_at' => Carbon::now(),
            ]);
    }

    public function revoke(string $jti): void
    {
        $this->query()
            ->where('jti', $jti)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => Carbon::now(),
                'updated_at' => Carbon::now(),
            ]);
    }

    public function revokeAllFor(string $authenticatableType, int|string $authenticatableId): void
    {
        $this->query()
            ->where('authenticatable_type', $authenticatableType)
            ->where('authenticatable_id', $authenticatableId)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => Carbon::now(),
                'updated_at' => Carbon::now(),
            ]);
    }

    public function revokeAllForGuard(string $authenticatableType, int|string $authenticatableId, string $guard): void
    {
        $this->query()
            ->where('authenticatable_type', $authenticatableType)
            ->where('authenticatable_id', $authenticatableId)
            ->where('guard', $guard)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => Carbon::now(),
                'updated_at' => Carbon::now(),
            ]);
    }

    public function isFamilyActive(string $familyId): bool
    {
        return $this->query()
            ->where('family_id', $familyId)
            ->whereNull('revoked_at')
            ->where('expires_at', '>', Carbon::now())
            ->exists();
    }

    public function prune(int $olderThanDays = 0, int $chunk = 1000): int
    {
        $threshold = Carbon::now()->subDays(max(0, $olderThanDays));
        $chunk = max(1, $chunk);
        $deleted = 0;

        do {
            $ids = $this->query()
                ->where('expires_at', '<', $threshold)
                ->limit($chunk)
                ->pluck('id');

            if ($ids->isEmpty()) {
                break;
            }

            $deleted += $this->query()->whereIn('id', $ids->all())->delete();
        } while (true);

        return $deleted;
    }

    public function rotate(string $oldJti, RefreshTokenRecord $replacement): bool
    {
        return $this->db->connection($this->connection)->transaction(function () use ($oldJti, $replacement): bool {
            if (! $this->consume($oldJti, $replacement->jti)) {
                return false;
            }

            $this->create($replacement);

            return true;
        });
    }

    private function query(): Builder
    {
        return $this->db->connection($this->connection)->table($this->table);
    }

    private function hydrate(stdClass $row): RefreshTokenRecord
    {
        return new RefreshTokenRecord(
            jti: (string) $row->jti,
            familyId: (string) $row->family_id,
            tokenHash: (string) $row->token_hash,
            authenticatableType: $row->authenticatable_type !== null ? (string) $row->authenticatable_type : null,
            authenticatableId: $row->authenticatable_id,
            issuedAt: Carbon::parse($row->issued_at)->getTimestamp(),
            expiresAt: Carbon::parse($row->expires_at)->getTimestamp(),
            usedAt: $row->used_at !== null ? Carbon::parse($row->used_at)->getTimestamp() : null,
            revokedAt: $row->revoked_at !== null ? Carbon::parse($row->revoked_at)->getTimestamp() : null,
            parentJti: $row->parent_jti !== null ? (string) $row->parent_jti : null,
            replacedByJti: $row->replaced_by_jti !== null ? (string) $row->replaced_by_jti : null,
            ip: $row->ip !== null ? (string) $row->ip : null,
            userAgent: $row->user_agent !== null ? (string) $row->user_agent : null,
            provider: $row->provider !== null ? (string) $row->provider : null,
            guard: $row->guard !== null ? (string) $row->guard : null,
            customClaims: $row->custom_claims !== null ? $this->decodeClaims((string) $row->custom_claims) : [],
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeClaims(string $json): array
    {
        /** @var array<string, mixed> $claims */
        $claims = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

        return $claims;
    }
}
