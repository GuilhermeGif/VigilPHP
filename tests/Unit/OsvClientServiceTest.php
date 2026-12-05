<?php

namespace Tests\Unit;

use App\Services\OsvClientService;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class OsvClientServiceTest extends TestCase
{
    public function test_consulta_em_lote_e_enriquece_multiplas_vulnerabilidades_em_paralelo(): void
    {
        $packages = [];
        $batchResults = [];

        for ($i = 0; $i < 50; $i++) {
            $packages[] = ['nome' => "vendor/pkg-{$i}", 'versao' => '1.0.0'];
            $batchResults[] = $i < 25
                ? ['vulns' => [['id' => "GHSA-test-0000-{$i}"]]]
                : [];
        }

        Http::fake([
            'api.osv.dev/v1/querybatch' => Http::response(['results' => $batchResults], 200),
            'api.osv.dev/v1/vulns/*' => Http::response([
                'id' => 'GHSA-test-0000-0',
                'aliases' => ['CVE-2026-99999'],
                'summary' => 'Falha simulada para teste de carga',
                'database_specific' => ['severity' => 'HIGH'],
                'severity' => [
                    ['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N'],
                ],
                'references' => [['url' => 'https://osv.dev/vulnerability/GHSA-test-0000-0']],
            ], 200),
        ]);

        $service = new OsvClientService;
        $resultado = $service->checkPackages($packages);

        $this->assertCount(25, $resultado);
        $this->assertSame('CVE-2026-99999', $resultado[0][0]['cve']);
        $this->assertSame('HIGH', $resultado[0][0]['severidade']);
        $this->assertSame(7.7, $resultado[0][0]['cvss_score']);
    }
}
