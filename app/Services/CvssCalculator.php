<?php

namespace App\Services;

class CvssCalculator
{
    public static function calculate(?string $vector): ?float
    {
        if (! $vector || (! str_starts_with($vector, 'CVSS:3.1/') && ! str_starts_with($vector, 'CVSS:3.0/'))) {
            return null;
        }

        $metrics = [];
        foreach (explode('/', $vector) as $part) {
            if (str_contains($part, ':')) {
                [$key, $val] = explode(':', $part, 2);
                $metrics[$key] = $val;
            }
        }

        $required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
        foreach ($required as $req) {
            if (! isset($metrics[$req])) {
                return null;
            }
        }

        $scopeChanged = $metrics['S'] === 'C';

        $av = match ($metrics['AV']) {
            'N' => 0.85,
            'A' => 0.62,
            'L' => 0.55,
            'P' => 0.20,
            default => null,
        };

        $ac = match ($metrics['AC']) {
            'L' => 0.77,
            'H' => 0.44,
            default => null,
        };

        $pr = match ($metrics['PR']) {
            'N' => 0.85,
            'L' => $scopeChanged ? 0.68 : 0.62,
            'H' => $scopeChanged ? 0.50 : 0.27,
            default => null,
        };

        $ui = match ($metrics['UI']) {
            'N' => 0.85,
            'R' => 0.62,
            default => null,
        };

        $ciaMap = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];
        $c = $ciaMap[$metrics['C']] ?? null;
        $i = $ciaMap[$metrics['I']] ?? null;
        $a = $ciaMap[$metrics['A']] ?? null;

        if (in_array(null, [$av, $ac, $pr, $ui, $c, $i, $a], true)) {
            return null;
        }

        $iss = 1 - ((1 - $c) * (1 - $i) * (1 - $a));

        if ($scopeChanged) {
            $impact = 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15);
        } else {
            $impact = 6.42 * $iss;
        }

        if ($impact <= 0) {
            return 0.0;
        }

        $exploitability = 8.22 * $av * $ac * $pr * $ui;

        $rawScore = $scopeChanged
            ? min(1.08 * ($impact + $exploitability), 10.0)
            : min($impact + $exploitability, 10.0);

        return self::roundUp($rawScore);
    }

    private static function roundUp(float $input): float
    {
        $intInput = (int) round($input * 100000);
        if (($intInput % 10000) === 0) {
            return $intInput / 100000.0;
        }

        return (floor($intInput / 10000) + 1) / 10.0;
    }
}
