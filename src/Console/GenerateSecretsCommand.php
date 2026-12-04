<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Foundation\Application as ApplicationContract;
use Illuminate\Foundation\Application;
use Illuminate\Support\Str;

class GenerateSecretsCommand extends Command
{
    protected $signature = 'jwt-auth:secrets {--force : Overwrite existing secrets without confirmation}';

    protected $description = 'Generate JWT secrets and write them to the .env file.';

    public function handle(): int
    {
        $envPath = $this->envPath();

        if (! is_file($envPath)) {
            $this->components->error('.env 文件不存在 (the .env file does not exist).');

            return self::FAILURE;
        }

        $this->updateExampleFile($envPath);

        if ($this->hasExistingSecrets($envPath) && ! $this->option('force')) {
            $this->components->warn('JWT_ACCESS_SECRET / JWT_REFRESH_SECRET already have values; continuing will overwrite the existing secrets.');

            if (! $this->confirm('Overwrite the existing secrets?', false)) {
                $this->components->info('No changes were made.');

                return self::SUCCESS;
            }
        }

        $this->setValues($envPath, [
            'JWT_ACCESS_SECRET' => Str::random(64),
            'JWT_REFRESH_SECRET' => Str::random(64),
        ]);

        $this->components->info('JWT secrets written to .env.');

        return self::SUCCESS;
    }

    private function envPath(): string
    {
        if ($this->laravel instanceof Application) {
            return $this->laravel->environmentFilePath();
        }

        /** @var ApplicationContract $app */
        $app = $this->laravel;

        return $app->basePath('.env');
    }

    private function updateExampleFile(string $envPath): void
    {
        $examplePath = dirname($envPath).DIRECTORY_SEPARATOR.'.env.example';

        if (! is_file($examplePath)) {
            return;
        }

        $this->setValues($examplePath, [
            'JWT_ACCESS_SECRET' => '',
            'JWT_REFRESH_SECRET' => '',
            'JWT_ACCESS_TTL' => '',
            'JWT_REFRESH_TTL' => '',
        ], onlyIfMissing: true);
    }

    private function hasExistingSecrets(string $path): bool
    {
        $contents = (string) file_get_contents($path);

        foreach (['JWT_ACCESS_SECRET', 'JWT_REFRESH_SECRET'] as $key) {
            if (preg_match('/^\s*'.preg_quote($key, '/').'\s*=\s*(\S.*)$/m', $contents) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, string> $values
     */
    private function setValues(string $path, array $values, bool $onlyIfMissing = false): void
    {
        $contents = (string) file_get_contents($path);
        $lines = preg_split("/\r\n|\n|\r/", $contents) ?: [];

        while ($lines !== [] && end($lines) === '') {
            array_pop($lines);
        }

        foreach ($values as $key => $value) {
            $pattern = '/^\s*'.preg_quote($key, '/').'\s*=/';
            $found = false;

            foreach ($lines as $index => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $found = true;

                    if (! $onlyIfMissing) {
                        $lines[$index] = $key.'='.$value;
                    }

                    break;
                }
            }

            if (! $found) {
                $lines[] = $key.'='.$value;
            }
        }

        file_put_contents($path, implode("\n", $lines)."\n");
    }
}
