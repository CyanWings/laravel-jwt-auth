<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Support;

use CyanWings\LaravelJwtAuth\Repositories\DatabaseRefreshTokenRepository;
use CyanWings\LaravelJwtAuth\Support\RefreshTokenRecord;
use RuntimeException;

class FailingDatabaseRepository extends DatabaseRefreshTokenRepository
{
    public function create(RefreshTokenRecord $record): void
    {
        throw new RuntimeException('Simulated storage failure.');
    }
}
