<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Console;

use CyanWings\LaravelJwtAuth\Contracts\RefreshTokenRepository;
use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;

class PruneCommand extends Command
{
    protected $signature = 'jwt-auth:prune
        {--days=0 : Only delete records that expired at least this many days ago}
        {--chunk=1000 : Number of records deleted per batch}';

    protected $description = 'Delete expired refresh token records (database driver only).';

    public function handle(ConfigRepository $config): int
    {
        if (! is_array($config->get('jwt-auth'))) {
            $this->components->error('The jwt-auth config is missing. Run: php artisan vendor:publish --tag=jwt-auth');

            return self::FAILURE;
        }

        if ($config->get('jwt-auth.storage.driver', 'database') === 'redis') {
            $this->components->info('The Redis driver stores tokens with a TTL; there is nothing to prune.');

            return self::SUCCESS;
        }

        $days = max(0, (int) $this->option('days'));
        $chunk = max(1, (int) $this->option('chunk'));

        $deleted = $this->repository()->prune($days, $chunk);

        $this->components->info(sprintf('Pruned %d expired refresh token record(s).', $deleted));

        return self::SUCCESS;
    }

    private function repository(): RefreshTokenRepository
    {
        $repository = $this->laravel->make(RefreshTokenRepository::class);

        if (! $repository instanceof RefreshTokenRepository) {
            throw new \RuntimeException('Unable to resolve the refresh token repository.');
        }

        return $repository;
    }
}
