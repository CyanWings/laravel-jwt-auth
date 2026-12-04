<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Repositories;

use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use Illuminate\Redis\Connections\Connection;
use Illuminate\Redis\Connections\PhpRedisConnection;

class RedisRefreshTokenRepository implements RefreshTokenRepository
{
    private const ROTATE_SCRIPT = <<<'LUA'
        if redis.call('EXISTS', KEYS[1]) == 1 then
            return 0
        end
        if redis.call('EXISTS', KEYS[2]) == 1 then
            return 0
        end
        if redis.call('EXISTS', KEYS[3]) == 1 then
            return 0
        end
        redis.call('SET', KEYS[1], ARGV[1] .. ':' .. ARGV[2], 'EX', ARGV[6])
        redis.call('SET', KEYS[4], ARGV[3], 'EX', ARGV[4])
        redis.call('SET', KEYS[5], '1', 'EX', ARGV[5])
        if ARGV[7] == '1' then
            redis.call('SADD', KEYS[6], ARGV[9])
            redis.call('EXPIRE', KEYS[6], ARGV[5])
        end
        if ARGV[8] == '1' then
            redis.call('SADD', KEYS[7], ARGV[9])
            redis.call('EXPIRE', KEYS[7], ARGV[5])
        end
        return 1
        LUA;

    public function __construct(
        private readonly Connection $connection,
        private readonly string $prefix = 'jwt_auth:',
        private readonly int $defaultTtl = 1209600,
    ) {
    }

    public function create(RefreshTokenRecord $record): void
    {
        $ttl = max(1, $record->expiresAt - time());

        $this->connection->setex($this->recordKey($record->jti), $ttl, $this->encode($record));

        $familyKey = $this->familyKey($record->familyId);
        $this->connection->setex($familyKey, $ttl, '1');

        if ($record->authenticatableType !== null && $record->authenticatableId !== null) {
            $userKey = $this->userFamiliesKey($record->authenticatableType, $record->authenticatableId);
            $this->connection->sadd($userKey, $record->familyId);
            $this->connection->expire($userKey, $ttl);

            if ($record->guard !== null) {
                $guardKey = $this->userGuardFamiliesKey($record->authenticatableType, $record->authenticatableId, $record->guard);
                $this->connection->sadd($guardKey, $record->familyId);
                $this->connection->expire($guardKey, $ttl);
            }
        }
    }

    public function find(string $jti): ?RefreshTokenRecord
    {
        $values = $this->connection->mget([$this->recordKey($jti), $this->usedKey($jti)]);

        $json = is_array($values) ? ($values[0] ?? null) : null;
        $usedValue = is_array($values) ? ($values[1] ?? null) : null;

        if (! is_string($json) || $json === '') {
            return null;
        }

        $record = $this->decode($json);

        $usedAt = null;
        $replacedByJti = $record->replacedByJti;

        if (is_string($usedValue) && $usedValue !== '') {
            [$at, $replaced] = array_pad(explode(':', $usedValue, 2), 2, '');
            $usedAt = $at !== '' ? (int) $at : time();

            if ($replaced !== '') {
                $replacedByJti = $replaced;
            }
        }

        $revokedAt = null;

        if ($this->connection->exists($this->revokedTokenKey($jti))
            || $this->connection->exists($this->revokedFamilyKey($record->familyId))) {
            $revokedAt = time();
        }

        if ($usedAt === null && $revokedAt === null) {
            return $record;
        }

        return new RefreshTokenRecord(
            jti: $record->jti,
            familyId: $record->familyId,
            tokenHash: $record->tokenHash,
            authenticatableType: $record->authenticatableType,
            authenticatableId: $record->authenticatableId,
            issuedAt: $record->issuedAt,
            expiresAt: $record->expiresAt,
            usedAt: $usedAt ?? $record->usedAt,
            revokedAt: $revokedAt ?? $record->revokedAt,
            parentJti: $record->parentJti,
            replacedByJti: $replacedByJti,
            ip: $record->ip,
            userAgent: $record->userAgent,
            provider: $record->provider,
            guard: $record->guard,
            customClaims: $record->customClaims,
        );
    }

    public function consume(string $jti, ?string $replacedByJti = null): bool
    {
        $key = $this->usedKey($jti);

        if (! $this->connection->setnx($key, time().':'.($replacedByJti ?? ''))) {
            return false;
        }

        $this->connection->expire($key, $this->defaultTtl);

        return true;
    }

    public function revokeFamily(string $familyId): void
    {
        $this->connection->setex($this->revokedFamilyKey($familyId), $this->defaultTtl, '1');
    }

    public function revoke(string $jti): void
    {
        $this->connection->setex($this->revokedTokenKey($jti), $this->defaultTtl, '1');
    }

    public function revokeAllFor(string $authenticatableType, int|string $authenticatableId): void
    {
        $userKey = $this->userFamiliesKey($authenticatableType, $authenticatableId);

        foreach ($this->connection->smembers($userKey) as $familyId) {
            $this->revokeFamily((string) $familyId);
        }

        $this->connection->del($userKey);
    }

    public function revokeAllForGuard(string $authenticatableType, int|string $authenticatableId, string $guard): void
    {
        $key = $this->userGuardFamiliesKey($authenticatableType, $authenticatableId, $guard);

        foreach ($this->connection->smembers($key) as $familyId) {
            $this->revokeFamily((string) $familyId);
        }

        $this->connection->del($key);
    }

    public function isFamilyActive(string $familyId): bool
    {
        if ($this->connection->exists($this->revokedFamilyKey($familyId))) {
            return false;
        }

        return (bool) $this->connection->exists($this->familyKey($familyId));
    }

    public function prune(int $olderThanDays = 0, int $chunk = 1000): int
    {
        return 0;
    }

    public function rotate(string $oldJti, RefreshTokenRecord $replacement): bool
    {
        $ttl = max(1, $replacement->expiresAt - time());

        $hasUser = '0';
        $userKey = $this->prefix.'user:_';
        $hasGuard = '0';
        $guardKey = $this->prefix.'user:_:_';

        if ($replacement->authenticatableType !== null && $replacement->authenticatableId !== null) {
            $hasUser = '1';
            $userKey = $this->userFamiliesKey($replacement->authenticatableType, $replacement->authenticatableId);

            if ($replacement->guard !== null) {
                $hasGuard = '1';
                $guardKey = $this->userGuardFamiliesKey($replacement->authenticatableType, $replacement->authenticatableId, $replacement->guard);
            }
        }

        $keysAndArguments = [
            $this->usedKey($oldJti),
            $this->revokedTokenKey($oldJti),
            $this->revokedFamilyKey($replacement->familyId),
            $this->recordKey($replacement->jti),
            $this->familyKey($replacement->familyId),
            $userKey,
            $guardKey,
            (string) time(),
            $replacement->jti,
            $this->encode($replacement),
            (string) $ttl,
            (string) $ttl,
            (string) $ttl,
            $hasUser,
            $hasGuard,
            $replacement->familyId,
        ];

        $result = $this->connection instanceof PhpRedisConnection
            ? $this->connection->eval(self::ROTATE_SCRIPT, 7, ...$keysAndArguments)
            : $this->connection->command('eval', [self::ROTATE_SCRIPT, 7, ...$keysAndArguments]);

        return (int) $result === 1;
    }

    private function recordKey(string $jti): string
    {
        return $this->prefix.'refresh:'.$jti;
    }

    private function usedKey(string $jti): string
    {
        return $this->prefix.'used:'.$jti;
    }

    private function revokedTokenKey(string $jti): string
    {
        return $this->prefix.'revoked:token:'.$jti;
    }

    private function revokedFamilyKey(string $familyId): string
    {
        return $this->prefix.'revoked:family:'.$familyId;
    }

    private function familyKey(string $familyId): string
    {
        return $this->prefix.'family:'.$familyId;
    }

    private function userFamiliesKey(string $type, int|string $id): string
    {
        return $this->prefix.'user:'.$type.':'.$id.':families';
    }

    private function userGuardFamiliesKey(string $type, int|string $id, string $guard): string
    {
        return $this->prefix.'user:'.$type.':'.$id.':'.$guard.':families';
    }

    private function encode(RefreshTokenRecord $record): string
    {
        return json_encode([
            'jti' => $record->jti,
            'family_id' => $record->familyId,
            'token_hash' => $record->tokenHash,
            'authenticatable_type' => $record->authenticatableType,
            'authenticatable_id' => $record->authenticatableId,
            'provider' => $record->provider,
            'guard' => $record->guard,
            'custom_claims' => $record->customClaims,
            'issued_at' => $record->issuedAt,
            'expires_at' => $record->expiresAt,
            'parent_jti' => $record->parentJti,
            'replaced_by_jti' => $record->replacedByJti,
            'ip' => $record->ip,
            'user_agent' => $record->userAgent,
        ], JSON_THROW_ON_ERROR);
    }

    private function decode(string $json): RefreshTokenRecord
    {
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

        return new RefreshTokenRecord(
            jti: (string) $data['jti'],
            familyId: (string) $data['family_id'],
            tokenHash: (string) $data['token_hash'],
            authenticatableType: $data['authenticatable_type'] !== null ? (string) $data['authenticatable_type'] : null,
            authenticatableId: $data['authenticatable_id'],
            issuedAt: (int) $data['issued_at'],
            expiresAt: (int) $data['expires_at'],
            parentJti: $data['parent_jti'] !== null ? (string) $data['parent_jti'] : null,
            replacedByJti: $data['replaced_by_jti'] !== null ? (string) $data['replaced_by_jti'] : null,
            ip: $data['ip'] !== null ? (string) $data['ip'] : null,
            userAgent: $data['user_agent'] !== null ? (string) $data['user_agent'] : null,
            provider: isset($data['provider']) ? (string) $data['provider'] : null,
            guard: isset($data['guard']) ? (string) $data['guard'] : null,
            customClaims: isset($data['custom_claims']) && is_array($data['custom_claims']) ? $data['custom_claims'] : [],
        );
    }
}
