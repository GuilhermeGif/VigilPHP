<?php

namespace App\Services;

use Illuminate\Http\Client\Pool;
use Illuminate\Support\Facades\Http;

class OsvClientService
{
    private const BASE_URL = 'https://api.osv.dev/v1';

    /**
     * @param  array<int, array{nome: string, versao: string}>  $packages
     * @return array<int, array<int, array<string, mixed>>> Índice do pacote => lista de vulnerabilidades detalhadas
     */
    public function checkPackages(array $packages): array
    {
        if (empty($packages)) {
            return [];
        }

        // Consulta em lote (OSV aceita até 1000 queries por requisição)
        $queries = array_map(fn (array $pkg) => [
            'package' => [
                'name' => $pkg['nome'],
                'ecosystem' => 'Packagist',
            ],
            'version' => $pkg['versao'],
        ], $packages);

        $batchResponse = Http::timeout(30)->post(self::BASE_URL.'/querybatch', [
            'queries' => $queries,
        ]);

        if ($batchResponse->failed()) {
            return [];
        }

        $results = $batchResponse->json('results', []);

        // Coleta todos os IDs únicos de vulnerabilidades encontradas
        $uniqueIds = [];
        $packageVulnIds = [];

        foreach ($results as $index => $result) {
            if (! empty($result['vulns'])) {
                foreach ($result['vulns'] as $vuln) {
                    $id = $vuln['id'];
                    $uniqueIds[$id] = true;
                    $packageVulnIds[$index][] = $id;
                }
            }
        }

        if (empty($uniqueIds)) {
            return [];
        }

        // Busca detalhes completos em paralelo
        $ids = array_keys($uniqueIds);
        $detailsMap = [];

        foreach (array_chunk($ids, 20) as $chunk) {
            $responses = Http::pool(function (Pool $pool) use ($chunk) {
                foreach ($chunk as $id) {
                    $pool->as($id)->timeout(15)->get(self::BASE_URL."/vulns/{$id}");
                }
            });

            foreach ($chunk as $id) {
                if (isset($responses[$id]) && $responses[$id]->successful()) {
                    $detailsMap[$id] = $this->normalizeVulnerability($responses[$id]->json());
                }
            }
        }

        // Reassocia os detalhes aos respectivos pacotes
        $final = [];
        foreach ($packageVulnIds as $index => $vulnIds) {
            foreach ($vulnIds as $id) {
                if (isset($detailsMap[$id])) {
                    $final[$index][] = $detailsMap[$id];
                }
            }
        }

        return $final;
    }

    private function normalizeVulnerability(array $data): array
    {
        $cve = collect($data['aliases'] ?? [])
            ->first(fn (string $alias) => str_starts_with($alias, 'CVE-'));

        $cvssVector = $data['severity'][0]['score'] ?? null;
        $rawSeverity = strtoupper((string) ($data['database_specific']['severity'] ?? ''));

        $severidade = match (true) {
            str_contains($rawSeverity, 'CRITICAL') => 'CRITICAL',
            str_contains($rawSeverity, 'HIGH') => 'HIGH',
            str_contains($rawSeverity, 'MODERATE'), str_contains($rawSeverity, 'MEDIUM') => 'MEDIUM',
            str_contains($rawSeverity, 'LOW') => 'LOW',
            default => 'UNKNOWN',
        };

        $cvssVector = is_string($data['severity'][0]['score'] ?? null)
            ? $data['severity'][0]['score']
            : null;

        $cvssScore = isset($data['database_specific']['cvss_score'])
            ? (float) $data['database_specific']['cvss_score']
            : CvssCalculator::calculate($cvssVector);

        return [
            'osv_id' => $data['id'],
            'cve' => $cve ?? $data['id'],
            'resumo' => $data['summary'] ?? ($data['details'] ? mb_substr($data['details'], 0, 220).'...' : 'Sem descrição disponível.'),
            'severidade' => $severidade,
            'cvss_score' => $cvssScore,
            'cvss_vector' => is_string($cvssVector) ? $cvssVector : null,
            'referencia_url' => $data['references'][0]['url'] ?? "https://osv.dev/vulnerability/{$data['id']}",
            'payload_raw' => $data,
        ];
    }
}
