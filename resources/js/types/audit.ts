export type Severidade = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface Vulnerabilidade {
    id: number;
    osv_id: string;
    cve: string | null;
    resumo: string;
    severidade: Severidade;
    cvss_score: number | null;
    cvss_vector: string | null;
    referencia_url: string | null;
}

export interface Dependencia {
    id: number;
    nome: string;
    versao: string;
    escopo: 'prod' | 'dev';
    tipo: 'direta' | 'transitiva';
    vulnerabilidades: Vulnerabilidade[];
}

export interface ProjetoResumo {
    id: number;
    nome: string;
    arquivo_nome: string;
    total_dependencias: number;
    total_vulnerabilidades: number;
    tempo_processamento_ms: number;
    created_at: string;
}

export interface ProjetoDetalhado extends ProjetoResumo {
    dependencias: Dependencia[];
}
