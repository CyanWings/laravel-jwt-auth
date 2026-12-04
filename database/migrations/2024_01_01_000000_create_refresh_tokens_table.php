<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('refresh_tokens', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('jti', 64)->unique();
            $table->string('family_id', 64)->index();
            $table->string('token_hash', 64)->index();
            $table->nullableMorphs('authenticatable');
            $table->string('provider')->nullable()->index();
            $table->string('guard')->nullable()->index();
            $table->json('custom_claims')->nullable();
            $table->string('parent_jti', 64)->nullable();
            $table->string('replaced_by_jti', 64)->nullable();
            $table->timestamp('issued_at');
            $table->timestamp('expires_at')->index();
            $table->timestamp('used_at')->nullable();
            $table->timestamp('revoked_at')->nullable();
            $table->string('ip', 45)->nullable();
            $table->string('user_agent')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('refresh_tokens');
    }
};
