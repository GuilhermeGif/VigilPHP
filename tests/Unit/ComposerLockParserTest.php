<?php

namespace Tests\Unit;

use App\Services\ComposerLockParser;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class ComposerLockParserTest extends TestCase
{
    private ComposerLockParser $parser;

    protected function setUp(): void
    {
        parent::setUp();
        $this->parser = new ComposerLockParser;
    }

    public function test_extrai_pacotes_e_separa_diretas_de_transitivas(): void
    {
        $json = json_encode([
            'packages' => [
                [
                    'name' => 'guzzlehttp/guzzle',
                    'version' => 'v6.5.0',
                    'require' => ['psr/http-message' => '^1.0'],
                ],
                [
                    'name' => 'psr/http-message',
                    'version' => '1.0.1',
                    'require' => [],
                ],
            ],
            'packages-dev' => [
                [
                    'name' => 'monolog/monolog',
                    'version' => '1.24.0',
                    'require' => [],
                ],
            ],
        ]);

        $resultado = $this->parser->parse($json);

        $this->assertCount(3, $resultado);
        $this->assertSame('6.5.0', $resultado[0]['versao']); // Remove prefixo 'v'
        $this->assertSame('direta', $resultado[0]['tipo']);
        $this->assertSame('prod', $resultado[0]['escopo']);

        $this->assertSame('transitiva', $resultado[1]['tipo']);
        $this->assertSame('dev', $resultado[2]['escopo']);
    }

    public function test_rejeita_arquivo_sem_estrutura_de_lockfile(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->parser->parse(json_encode([
            'require' => ['guzzlehttp/guzzle' => '6.5.0'],
        ]));
    }

    public function test_processa_lista_grande_de_pacotes(): void
    {
        $packages = [];
        for ($i = 1; $i <= 150; $i++) {
            $packages[] = [
                'name' => "vendor/pacote-{$i}",
                'version' => "1.0.{$i}",
                'require' => $i > 1 ? ['vendor/pacote-'.($i - 1) => '^1.0'] : [],
            ];
        }

        $resultado = $this->parser->parse(json_encode(['packages' => $packages]));

        $this->assertCount(150, $resultado);
        $this->assertSame('transitiva', $resultado[0]['tipo']);
        $this->assertSame('direta', $resultado[149]['tipo']);
    }
}
