<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Dependencia extends Model
{
    protected $table = 'dependencias';

    protected $fillable = ['projeto_id', 'nome', 'versao', 'escopo', 'tipo'];

    public function projeto(): BelongsTo
    {
        return $this->belongsTo(Projeto::class, 'projeto_id');
    }

    public function vulnerabilidades(): HasMany
    {
        return $this->hasMany(Vulnerabilidade::class, 'dependencia_id');
    }
}
