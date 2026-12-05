<?php

namespace App\Http\Controllers;

use App\Models\Projeto;
use App\Services\ComposerLockParser;
use App\Services\OsvClientService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;
use Inertia\Inertia;
use Inertia\Response;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\StreamedResponse;

class AuditController extends Controller
{
    public function __construct(
        private readonly ComposerLockParser $parser,
        private readonly OsvClientService $osvClient,
    ) {}

    public function index(Request $request): Response
    {
        $projetos = Projeto::query()
            ->latest()
            ->get([
                'id',
                'nome',
                'arquivo_nome',
                'total_dependencias',
                'total_vulnerabilidades',
                'tempo_processamento_ms',
                'created_at',
            ]);

        $selectedId = $request->integer('projeto') ?: $projetos->first()?->id;

        $projetoAtual = $selectedId
            ? Projeto::with(['dependencias.vulnerabilidades'])->find($selectedId)
            : null;

        return Inertia::render('Auditoria', [
            'projetos' => $projetos,
            'projetoAtual' => $projetoAtual,
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $request->validate([
            'nome' => ['required', 'string', 'max:120'],
            'lockfile' => ['required', 'file', 'max:10240'],
        ]);

        $startTime = microtime(true);

        $rawContent = file_get_contents($request->file('lockfile')->getRealPath());

        try {
            $parsedPackages = $this->parser->parse($rawContent);
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages([
                'lockfile' => 'Envie um arquivo composer.lock válido (com as chaves "packages" ou "packages-dev").',
            ]);
        }

        $vulnsByIndex = $this->osvClient->checkPackages($parsedPackages);

        $elapsedMs = (int) round((microtime(true) - $startTime) * 1000);

        $projeto = DB::transaction(function () use ($request, $parsedPackages, $vulnsByIndex, $elapsedMs) {
            $totalVulns = collect($vulnsByIndex)->flatten(1)->count();

            $projeto = Projeto::create([
                'nome' => $request->string('nome'),
                'arquivo_nome' => $request->file('lockfile')->getClientOriginalName(),
                'total_dependencias' => count($parsedPackages),
                'total_vulnerabilidades' => $totalVulns,
                'tempo_processamento_ms' => $elapsedMs,
            ]);

            foreach ($parsedPackages as $index => $pkg) {
                $dependencia = $projeto->dependencias()->create($pkg);

                foreach ($vulnsByIndex[$index] ?? [] as $vuln) {
                    $dependencia->vulnerabilidades()->create($vuln);
                }
            }

            return $projeto;
        });

        return redirect()->route('home', ['projeto' => $projeto->id]);
    }

    // Emissão de relatório sumarizado
    public function exportReport(Projeto $projeto): StreamedResponse
    {
        $projeto->load('dependencias.vulnerabilidades');

        $report = [
            'ferramenta' => 'VigilPHP - Análise de Composição de Software (SCA)',
            'gerado_em' => now()->toIso8601String(),
            'projeto' => [
                'nome' => $projeto->nome,
                'arquivo' => $projeto->arquivo_nome,
                'total_dependencias' => $projeto->total_dependencias,
                'total_vulnerabilidades' => $projeto->total_vulnerabilidades,
                'tempo_processamento_ms' => $projeto->tempo_processamento_ms,
            ],
            'resumo_severidade' => $projeto->dependencias
                ->flatMap->vulnerabilidades
                ->countBy('severidade'),
            'vulnerabilidades' => $projeto->dependencias
                ->filter(fn ($dep) => $dep->vulnerabilidades->isNotEmpty())
                ->values()
                ->map(fn ($dep) => [
                    'pacote' => $dep->nome,
                    'versao' => $dep->versao,
                    'escopo' => $dep->escopo,
                    'tipo' => $dep->tipo,
                    'falhas' => $dep->vulnerabilidades->map(fn ($v) => [
                        'osv_id' => $v->osv_id,
                        'cve' => $v->cve,
                        'severidade' => $v->severidade,
                        'cvss_score' => $v->cvss_score,
                        'cvss_vector' => $v->cvss_vector,
                        'resumo' => $v->resumo,
                        'referencia_url' => $v->referencia_url,
                    ]),
                ]),
        ];

        $filename = "relatorio-vigilphp-{$projeto->id}.json";

        return response()->streamDownload(function () use ($report) {
            echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }, $filename, ['Content-Type' => 'application/json']);
    }

    public function viewReport(Projeto $projeto): View
    {
        $projeto->load('dependencias.vulnerabilidades');

        $todasVulns = $projeto->dependencias->flatMap->vulnerabilidades;

        $resumo = [
            'CRITICAL' => $todasVulns->where('severidade', 'CRITICAL')->count(),
            'HIGH' => $todasVulns->where('severidade', 'HIGH')->count(),
            'MEDIUM' => $todasVulns->where('severidade', 'MEDIUM')->count(),
            'LOW' => $todasVulns->where('severidade', 'LOW')->count(),
            'seguros' => $projeto->dependencias->filter(fn ($d) => $d->vulnerabilidades->isEmpty())->count(),
        ];

        return view('relatorio', [
            'projeto' => $projeto,
            'resumo' => $resumo,
        ]);
    }
}
