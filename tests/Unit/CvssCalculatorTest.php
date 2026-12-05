<?php

namespace Tests\Unit;

use App\Services\CvssCalculator;
use PHPUnit\Framework\TestCase;

class CvssCalculatorTest extends TestCase
{
    public function test_calcula_score_cvss_31_corretamente(): void
    {
        // Vetor real do GHSA-25mq-v84q-4j7r (Guzzle) -> Score oficial 7.7
        $scoreHigh = CvssCalculator::calculate('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N');
        $this->assertSame(7.7, $scoreHigh);

        // Vetor crítico padrão -> Score oficial 9.8
        $scoreCritical = CvssCalculator::calculate('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
        $this->assertSame(9.8, $scoreCritical);
    }

    public function test_retorna_null_para_cvss_40_ou_vetor_invalido(): void
    {
        $this->assertNull(CvssCalculator::calculate('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N'));
        $this->assertNull(CvssCalculator::calculate(null));
        $this->assertNull(CvssCalculator::calculate('vetor-invalido'));
    }
}
