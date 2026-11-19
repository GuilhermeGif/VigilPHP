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
        Schema::create('vulnerabilidades', function (Blueprint $table) {
            $table->id();
            $table->foreignId('dependencia_id')->constrained('dependencias')->cascadeOnDelete();
            $table->string('osv_id');
            $table->string('cve')->nullable();
            $table->text('resumo');
            $table->enum('severidade', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'])->default('UNKNOWN');
            $table->decimal('cvss_score', 3, 1)->nullable();
            $table->string('cvss_vector')->nullable();
            $table->string('referencia_url')->nullable();
            $table->json('payload_raw')->nullable(); // Para análise documental (Seção 3.2.4)
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('vulnerabilidades');
    }
};
