<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::create('projetos', function (Blueprint $table) {
            $table->id();
            $table->string('nome');
            $table->string('arquivo_nome')->default('composer.lock');
            $table->unsignedInteger('total_dependencias')->default(0);
            $table->unsignedInteger('total_vulnerabilidades')->default(0);
            $table->unsignedInteger('tempo_processamento_ms')->default(0); // Métrica para o Cap. 5
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('projetos');
    }
};
