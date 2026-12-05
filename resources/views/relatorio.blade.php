@php
    $labelsSeveridade = [
        'CRITICAL' => 'CRÍTICO',
        'HIGH' => 'ALTO',
        'MEDIUM' => 'MÉDIO',
        'LOW' => 'BAIXO',
        'UNKNOWN' => 'INDEFINIDO',
    ];

    $pesosSeveridade = [
        'CRITICAL' => 5,
        'HIGH' => 4,
        'MEDIUM' => 3,
        'LOW' => 2,
        'UNKNOWN' => 1,
    ];

    $linhasOrdenadas = $projeto->dependencias
        ->flatMap(fn ($dep) => $dep->vulnerabilidades->map(fn ($vuln) => ['dep' => $dep, 'vuln' => $vuln]))
        ->sort(function ($a, $b) use ($pesosSeveridade) {
            $pesoA = $pesosSeveridade[$a['vuln']->severidade] ?? 0;
            $pesoB = $pesosSeveridade[$b['vuln']->severidade] ?? 0;
            if ($pesoA !== $pesoB) {
                return $pesoB <=> $pesoA;
            }
            return (float) ($b['vuln']->cvss_score ?? 0) <=> (float) ($a['vuln']->cvss_score ?? 0);
        });
@endphp
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Relatório de Segurança — {{ $projeto->nome }} | VigilPHP</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
        .container { max-width: 960px; margin: 0 auto; background: #fff; padding: 40px; border-radius: 12px; border: 1px solid #e2e8f0; }
        .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; gap: 16px; }
        .header h1 { margin: 0; font-size: 22px; }
        .header p { margin: 4px 0 0; font-size: 13px; color: #475569; }
        .btn-print { background: #0f172a; color: #fff; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 13px; white-space: nowrap; }
        .btn-print:hover { background: #1e293b; }
        .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 28px; }
        .card { padding: 14px; border-radius: 8px; border: 1px solid #cbd5e1; }
        .card-label { font-size: 12px; color: #475569; font-weight: 600; }
        .card-value { font-size: 24px; font-weight: 700; margin-top: 4px; }
        .crit { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
        .med { background: #fffbeb; border-color: #fde68a; color: #92400e; }
        .ok { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
        table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
        th, td { border: 1px solid #cbd5e1; padding: 10px; text-align: left; vertical-align: top; }
        th { background: #f1f5f9; font-weight: 700; }
        .nowrap { white-space: nowrap; }
        .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; border: 1px solid transparent; }
        .b-CRITICAL, .b-HIGH { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
        .b-MEDIUM { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
        .b-LOW, .b-UNKNOWN { background: #e2e8f0; color: #334155; border-color: #cbd5e1; }
        .footer { margin-top: 32px; font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }
        @media print {
            body { background: #fff; padding: 0; }
            .container { border: none; padding: 0; max-width: 100%; }
            .no-print { display: none; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>Relatório de Auditoria de Dependências — VigilPHP</h1>
                <p>
                    <strong>Projeto:</strong> {{ $projeto->nome }} ({{ $projeto->arquivo_nome }}) &middot;
                    <strong>Data:</strong> {{ $projeto->created_at->format('d/m/Y H:i') }} &middot;
                    <strong>Tempo de análise:</strong> {{ $projeto->tempo_processamento_ms }} ms
                </p>
            </div>
            <button type="button" class="btn-print no-print" onclick="window.print()">Salvar PDF / Imprimir</button>
        </div>

        <div class="grid">
            <div class="card">
                <div class="card-label">Pacotes Lidos</div>
                <div class="card-value">{{ $projeto->total_dependencias }}</div>
            </div>
            <div class="card crit">
                <div class="card-label">Crítico / Alto</div>
                <div class="card-value">{{ $resumo['CRITICAL'] + $resumo['HIGH'] }}</div>
            </div>
            <div class="card med">
                <div class="card-label">Médio</div>
                <div class="card-value">{{ $resumo['MEDIUM'] }}</div>
            </div>
            <div class="card ok">
                <div class="card-label">Pacotes Seguros</div>
                <div class="card-value">{{ $resumo['seguros'] }}</div>
            </div>
        </div>

        <h2 style="font-size: 16px; margin-bottom: 8px;">Detalhamento das Vulnerabilidades Encontradas ({{ $projeto->total_vulnerabilidades }})</h2>

        @if ($projeto->total_vulnerabilidades === 0)
            <p style="color: #065f46; font-weight: 600;">Nenhuma vulnerabilidade conhecida foi identificada na base OSV para este projeto.</p>
        @else
            <table>
                <thead>
                    <tr>
                        <th>Pacote / Versão</th>
                        <th>Escopo / Tipo</th>
                        <th>Identificador</th>
                        <th>Severidade / CVSS</th>
                        <th>Resumo da Falha</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($linhasOrdenadas as $item)
                        @php
                            $dep = $item['dep'];
                            $vuln = $item['vuln'];
                        @endphp
                        <tr>
                            <td>
                                <strong>{{ $dep->nome }}</strong><br>
                                <span style="color:#475569;">v{{ $dep->versao }}</span>
                            </td>
                            <td>
                                {{ $dep->escopo === 'prod' ? 'Produção' : 'Desenvolvimento' }}<br>
                                {{ ucfirst($dep->tipo) }}
                            </td>
                            <td class="nowrap" style="font-family: monospace;">{{ $vuln->cve ?? $vuln->osv_id }}</td>
                            <td class="nowrap">
                                <span class="badge b-{{ $vuln->severidade }}">
                                    {{ $labelsSeveridade[$vuln->severidade] ?? $vuln->severidade }}
                                    @if ($vuln->cvss_score !== null)
                                        &middot; {{ number_format($vuln->cvss_score, 1) }}
                                    @endif
                                </span>
                            </td>
                            <td>
                                {{ $vuln->resumo }}
                                @if ($vuln->referencia_url)
                                    <br><a href="{{ $vuln->referencia_url }}" target="_blank" style="color:#2563eb; font-size:12px;">Referência técnica</a>
                                @endif
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        @endif

        <div class="footer">
            Relatório gerado automaticamente pelo <strong>VigilPHP</strong> (Análise de Composição de Software via <code>composer.lock</code> e API OSV).
        </div>
    </div>
</body>
</html>
