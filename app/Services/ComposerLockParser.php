<?php

namespace App\Services;

use InvalidArgumentException;

class ComposerLockParser
{
    /**
     * @return array<int, array{nome: string, versao: string, escopo: string, tipo: string}>
     */
    public function parse(string $rawJson): array
    {
        $decoded = json_decode($rawJson, true);

        if (! is_array($decoded) || (! isset($decoded['packages']) && ! isset($decoded['packages-dev']))) {
            throw new InvalidArgumentException('Arquivo composer.lock inválido ou fora do padrão JSON do Composer.');
        }

        $prodPackages = $decoded['packages'] ?? [];
        $devPackages = $decoded['packages-dev'] ?? [];
        $allPackages = array_merge($prodPackages, $devPackages);

        // Mapeia todos os pacotes que são requeridos por outros pacotes (transitivos)
        $requiredByOthers = [];
        foreach ($allPackages as $pkg) {
            foreach (array_keys($pkg['require'] ?? []) as $reqName) {
                $requiredByOthers[$reqName] = true;
            }
        }

        $extracted = [];

        foreach ($prodPackages as $pkg) {
            $extracted[] = $this->formatPackage($pkg, 'prod', isset($requiredByOthers[$pkg['name']]));
        }

        foreach ($devPackages as $pkg) {
            $extracted[] = $this->formatPackage($pkg, 'dev', isset($requiredByOthers[$pkg['name']]));
        }

        return $extracted;
    }

    private function formatPackage(array $pkg, string $escopo, bool $isTransitive): array
    {
        return [
            'nome' => $pkg['name'],
            'versao' => ltrim((string) ($pkg['version'] ?? ''), 'v'),
            'escopo' => $escopo,
            'tipo' => $isTransitive ? 'transitiva' : 'direta',
        ];
    }
}
