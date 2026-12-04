<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Tests\Feature;

use CyanWings\LaravelJwtAuth\Tests\TestCase;

class GenerateSecretsCommandTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->directory = sys_get_temp_dir().'/jwt-auth-'.uniqid();
        mkdir($this->directory);
        $this->app->useEnvironmentPath($this->directory);
    }

    protected function tearDown(): void
    {
        @unlink($this->directory.'/.env');
        @unlink($this->directory.'/.env.example');
        @rmdir($this->directory);

        parent::tearDown();
    }

    public function test_it_writes_secrets_to_env_and_empty_placeholders_to_example(): void
    {
        file_put_contents($this->directory.'/.env', "APP_NAME=Demo\nJWT_ACCESS_SECRET=old\n");
        file_put_contents($this->directory.'/.env.example', "APP_NAME=Demo\n");

        $this->artisan('jwt-auth:secrets', ['--force' => true])->assertSuccessful();

        $env = (string) file_get_contents($this->directory.'/.env');

        $this->assertStringContainsString('APP_NAME=Demo', $env);
        $this->assertStringNotContainsString('JWT_ACCESS_SECRET=old', $env);
        $this->assertMatchesRegularExpression('/^JWT_ACCESS_SECRET=.{64}$/m', $env);
        $this->assertMatchesRegularExpression('/^JWT_REFRESH_SECRET=.{64}$/m', $env);

        $example = (string) file_get_contents($this->directory.'/.env.example');

        $this->assertMatchesRegularExpression('/^JWT_ACCESS_SECRET=$/m', $example);
        $this->assertMatchesRegularExpression('/^JWT_REFRESH_SECRET=$/m', $example);
        $this->assertMatchesRegularExpression('/^JWT_ACCESS_TTL=$/m', $example);
        $this->assertMatchesRegularExpression('/^JWT_REFRESH_TTL=$/m', $example);
    }

    public function test_it_does_not_duplicate_keys_that_already_exist(): void
    {
        file_put_contents($this->directory.'/.env', "JWT_ACCESS_SECRET=old\nJWT_REFRESH_SECRET=old\n");
        file_put_contents($this->directory.'/.env.example', "JWT_ACCESS_SECRET=\nJWT_REFRESH_SECRET=\nJWT_ACCESS_TTL=\nJWT_REFRESH_TTL=\n");

        $this->artisan('jwt-auth:secrets', ['--force' => true])->assertSuccessful();

        $example = (string) file_get_contents($this->directory.'/.env.example');

        $this->assertSame(1, substr_count($example, 'JWT_ACCESS_SECRET='));
        $this->assertSame(1, substr_count($example, 'JWT_REFRESH_SECRET='));
        $this->assertSame(1, substr_count($example, 'JWT_ACCESS_TTL='));
        $this->assertSame(1, substr_count($example, 'JWT_REFRESH_TTL='));
    }

    public function test_it_warns_and_aborts_before_overwriting_existing_secrets(): void
    {
        file_put_contents($this->directory.'/.env', "JWT_ACCESS_SECRET=old-access\nJWT_REFRESH_SECRET=old-refresh\n");

        $this->artisan('jwt-auth:secrets')
            ->expectsConfirmation('Overwrite the existing secrets?', 'no')
            ->assertSuccessful();

        $env = (string) file_get_contents($this->directory.'/.env');

        $this->assertStringContainsString('JWT_ACCESS_SECRET=old-access', $env);
        $this->assertStringContainsString('JWT_REFRESH_SECRET=old-refresh', $env);
    }

    public function test_it_writes_without_prompt_when_no_secrets_exist(): void
    {
        file_put_contents($this->directory.'/.env', "APP_NAME=Demo\n");

        $this->artisan('jwt-auth:secrets')->assertSuccessful();

        $env = (string) file_get_contents($this->directory.'/.env');

        $this->assertMatchesRegularExpression('/^JWT_ACCESS_SECRET=.{64}$/m', $env);
        $this->assertMatchesRegularExpression('/^JWT_REFRESH_SECRET=.{64}$/m', $env);
    }

    public function test_it_fails_when_env_file_is_missing(): void
    {
        $this->artisan('jwt-auth:secrets')->assertExitCode(1);
    }
}
