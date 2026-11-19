<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Vulnerabilidade extends Model
{
    protected $table = 'vulnerabilidades';

    protected $fillable = [
        'dependencia_id',
        'osv_id',
        'cve',
        'resumo',
        'severidade',
        'cvss_score',
        'cvss_vector',
        'referencia_url',
        'payload_raw',
    ];

    protected $casts = [
        'payload_raw' => 'array',
        'cvss_score' => 'float',
    ];

    public function dependencia(): BelongsTo
    {
        return $this->belongsTo(Dependencia::class, 'dependencia_id');
    }
}
