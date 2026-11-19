<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasManyThrough;


class Projeto extends Model
{

    protected $table = 'projetos';

    protected $fillable = [
        'nome',
        'arquivo_nome',
        'total_dependencias',
        'total_vulnerabilidades',
        'tempo_processamento_ms',
    ];

    public function dependencias(): HasMany
    {
        return $this->hasMany(Dependencia::class, 'projeto_id');
    }

    public function vulnerabilidades(): HasManyThrough
    {
        return $this->hasManyThrough(Vulnerabilidade::class, Dependencia::class, 'projeto_id', 'dependencia_id');
    }
}
