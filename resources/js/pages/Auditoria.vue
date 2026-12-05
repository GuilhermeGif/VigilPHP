<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import type {
    ProjetoDetalhado,
    ProjetoResumo,
    Severidade,
    Vulnerabilidade,
} from '@/types/audit';

const props = defineProps<{
    projetos: ProjetoResumo[];
    projetoAtual: ProjetoDetalhado | null;
}>();

const form = useForm<{
    nome: string;
    lockfile: File | null;
}>({
    nome: '',
    lockfile: null,
});

const fileInputRef = ref<HTMLInputElement | null>(null);
const filtroSeveridade = ref<string>('ALL');
const apenasVulneraveis = ref<boolean>(true);
const busca = ref<string>('');
const cardsAbertos = ref<Record<number, boolean>>({});

const pesoSeveridade: Record<Severidade, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    UNKNOWN: 1,
};

const labelSeveridade: Record<Severidade, string> = {
    CRITICAL: 'Crítico',
    HIGH: 'Alto',
    MEDIUM: 'Médio',
    LOW: 'Baixo',
    UNKNOWN: 'Indefinido',
};

function onFileChange(event: Event) {
    const target = event.target as HTMLInputElement;
    form.lockfile = target.files?.[0] ?? null;
}

function submitAudit() {
    form.post('/auditorias', {
        forceFormData: true,
        onSuccess: () => {
            form.reset();
            if (fileInputRef.value) {
                fileInputRef.value.value = '';
            }
        },
    });
}

function selecionarProjeto(id: number) {
    cardsAbertos.value = {};
    router.get('/', { projeto: id }, { preserveScroll: true });
}

function alternarCard(depId: number) {
    cardsAbertos.value[depId] = !cardsAbertos.value[depId];
}

function ordenarVulnerabilidades(vulns: Vulnerabilidade[]): Vulnerabilidade[] {
    return [...vulns].sort((a, b) => {
        const diffPeso =
            pesoSeveridade[b.severidade] - pesoSeveridade[a.severidade];
        if (diffPeso !== 0) return diffPeso;
        return (Number(b.cvss_score) || 0) - (Number(a.cvss_score) || 0);
    });
}

function maiorSeveridade(vulns: Vulnerabilidade[]): Severidade | undefined {
    if (vulns.length === 0) return undefined;
    return ordenarVulnerabilidades(vulns)[0].severidade;
}

function formatCvss(score: number | null): string | null {
    if (score === null || score === undefined) return null;
    const numeric = Number(score);
    return Number.isNaN(numeric) ? null : numeric.toFixed(1);
}

const resumoMetricas = computed(() => {
    const deps = props.projetoAtual?.dependencias ?? [];
    const todasVulns = deps.flatMap((d) => d.vulnerabilidades);

    return {
        criticoAlto: todasVulns.filter(
            (v) => v.severidade === 'CRITICAL' || v.severidade === 'HIGH',
        ).length,
        medio: todasVulns.filter((v) => v.severidade === 'MEDIUM').length,
        baixoOutros: todasVulns.filter(
            (v) => v.severidade === 'LOW' || v.severidade === 'UNKNOWN',
        ).length,
        seguros: deps.filter((d) => d.vulnerabilidades.length === 0).length,
    };
});

const dependenciasFiltradas = computed(() => {
    const deps = props.projetoAtual?.dependencias ?? [];

    return deps
        .filter((dep) => {
            if (apenasVulneraveis.value && dep.vulnerabilidades.length === 0)
                return false;
            if (
                busca.value &&
                !dep.nome.toLowerCase().includes(busca.value.toLowerCase())
            )
                return false;
            if (filtroSeveridade.value !== 'ALL') {
                return dep.vulnerabilidades.some(
                    (v) => v.severidade === filtroSeveridade.value,
                );
            }
            return true;
        })
        .sort((a, b) => {
            const maxA = Math.max(
                0,
                ...a.vulnerabilidades.map((v) => pesoSeveridade[v.severidade]),
            );
            const maxB = Math.max(
                0,
                ...b.vulnerabilidades.map((v) => pesoSeveridade[v.severidade]),
            );
            return maxB - maxA;
        });
});

function cardClasses(severidade?: Severidade): string {
    if (!severidade) return 'bg-emerald-50/70 border-emerald-600';
    if (severidade === 'CRITICAL' || severidade === 'HIGH')
        return 'bg-red-50/70 border-red-600';
    if (severidade === 'MEDIUM') return 'bg-amber-50/70 border-amber-500';
    return 'bg-slate-50 border-slate-500';
}

function badgeClasses(severidade: Severidade): string {
    if (severidade === 'CRITICAL' || severidade === 'HIGH')
        return 'bg-red-100 text-red-900 border-red-300';
    if (severidade === 'MEDIUM')
        return 'bg-amber-100 text-amber-900 border-amber-300';
    return 'bg-slate-200 text-slate-800 border-slate-300';
}
</script>

<template>
    <Head title="VigilPHP — Gestão de Risco em Dependências" />

    <div class="min-h-screen bg-slate-100 text-slate-900">
        <!-- Barra Superior Própria do VigilPHP -->
        <header class="border-b border-slate-800 bg-slate-900 text-white">
            <div
                class="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-4 sm:flex-row sm:items-center sm:justify-between"
            >
                <div class="flex items-center gap-3">
                    <div
                        class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-600"
                        aria-hidden="true"
                    >
                        <svg
                            class="h-6 w-6 text-white"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            viewBox="0 0 24 24"
                        >
                            <path
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                d="M12 3l7 4v5c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V7l7-4z"
                            />
                            <path
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                d="M9 12l2 2 4-4"
                            />
                        </svg>
                    </div>
                    <div>
                        <h1
                            class="text-xl leading-tight font-bold tracking-tight"
                        >
                            VigilPHP
                        </h1>
                        <p class="text-xs text-slate-300">
                            Auditoria de Dependências PHP (<code
                                class="font-mono text-blue-300"
                                >composer.lock</code
                            >) via API OSV
                        </p>
                    </div>
                </div>

                <div
                    v-if="projetoAtual"
                    class="flex flex-wrap items-center gap-2"
                >
                    <a
                        :href="`/auditorias/${projetoAtual.id}/relatorio/visual`"
                        target="_blank"
                        rel="noopener"
                        class="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-500 focus:ring-2 focus:ring-blue-400 focus:outline-none"
                    >
                        Relatório Executivo (PDF)
                    </a>
                    <a
                        :href="`/auditorias/${projetoAtual.id}/relatorio`"
                        class="inline-flex items-center rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 transition hover:bg-slate-700 focus:ring-2 focus:ring-slate-500 focus:outline-none"
                    >
                        Exportar JSON
                    </a>
                </div>
            </div>
        </header>

        <div
            class="mx-auto grid max-w-6xl grid-cols-1 gap-6 px-4 py-8 lg:grid-cols-3"
        >
            <!-- Coluna Esquerda: Upload + Histórico -->
            <aside class="space-y-6" aria-label="Envio de arquivos e histórico">
                <form
                    @submit.prevent="submitAudit"
                    class="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
                >
                    <h2 class="text-base font-bold text-slate-900">
                        Nova Auditoria
                    </h2>

                    <div>
                        <label
                            for="nome-projeto"
                            class="mb-1 block text-xs font-semibold text-slate-700"
                        >
                            Nome do Projeto
                        </label>
                        <input
                            id="nome-projeto"
                            v-model="form.nome"
                            type="text"
                            placeholder="Ex: E-commerce Legado"
                            required
                            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:ring-2 focus:ring-blue-200 focus:outline-none"
                        />
                        <p
                            v-if="form.errors.nome"
                            role="alert"
                            class="mt-1 text-xs text-red-700"
                        >
                            {{ form.errors.nome }}
                        </p>
                    </div>

                    <div>
                        <label
                            for="arquivo-lock"
                            class="mb-1 block text-xs font-semibold text-slate-700"
                        >
                            Arquivo composer.lock
                        </label>
                        <input
                            id="arquivo-lock"
                            ref="fileInputRef"
                            type="file"
                            accept=".lock,.json"
                            required
                            @change="onFileChange"
                            class="block w-full cursor-pointer text-xs text-slate-700 file:mr-3 file:rounded-lg file:border-0 file:bg-blue-50 file:px-3 file:py-2 file:font-semibold file:text-blue-800 hover:file:bg-blue-100"
                        />
                        <p
                            v-if="form.errors.lockfile"
                            role="alert"
                            class="mt-1 text-xs text-red-700"
                        >
                            {{ form.errors.lockfile }}
                        </p>
                    </div>

                    <button
                        type="submit"
                        :disabled="form.processing"
                        class="w-full rounded-lg bg-blue-600 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-700 focus:ring-2 focus:ring-blue-400 focus:outline-none disabled:opacity-50"
                    >
                        {{
                            form.processing
                                ? 'Consultando API OSV...'
                                : 'Executar Auditoria'
                        }}
                    </button>
                </form>

                <section
                    class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
                    aria-labelledby="titulo-historico"
                >
                    <h2
                        id="titulo-historico"
                        class="mb-3 text-base font-bold text-slate-900"
                    >
                        Histórico de Auditorias
                    </h2>
                    <p
                        v-if="projetos.length === 0"
                        class="text-xs text-slate-600"
                    >
                        Nenhuma auditoria registrada até o momento.
                    </p>
                    <ul v-else class="space-y-2">
                        <li v-for="proj in projetos" :key="proj.id">
                            <button
                                type="button"
                                @click="selecionarProjeto(proj.id)"
                                :aria-current="
                                    projetoAtual?.id === proj.id
                                        ? 'true'
                                        : undefined
                                "
                                :class="[
                                    'w-full rounded-lg border p-3 text-left text-xs transition focus:ring-2 focus:ring-blue-400 focus:outline-none',
                                    projetoAtual?.id === proj.id
                                        ? 'border-blue-600 bg-blue-50'
                                        : 'border-slate-200 hover:bg-slate-50',
                                ]"
                            >
                                <div class="font-bold text-slate-900">
                                    {{ proj.nome }}
                                </div>
                                <div
                                    class="mt-1 flex justify-between text-slate-600"
                                >
                                    <span
                                        >{{
                                            proj.total_dependencias
                                        }}
                                        pacotes</span
                                    >
                                    <span
                                        :class="
                                            proj.total_vulnerabilidades > 0
                                                ? 'font-bold text-red-700'
                                                : 'font-bold text-emerald-700'
                                        "
                                    >
                                        {{ proj.total_vulnerabilidades }}
                                        {{
                                            proj.total_vulnerabilidades === 1
                                                ? 'falha'
                                                : 'falhas'
                                        }}
                                    </span>
                                </div>
                            </button>
                        </li>
                    </ul>
                </section>
            </aside>

            <!-- Coluna Direita: Painel de Resultados -->
            <main class="space-y-6 lg:col-span-2" aria-live="polite">
                <div
                    v-if="!projetoAtual"
                    class="rounded-xl border border-slate-200 bg-white p-12 text-center text-slate-600 shadow-sm"
                >
                    Envie um arquivo
                    <code class="rounded bg-slate-100 px-1.5 py-0.5 font-mono"
                        >composer.lock</code
                    >
                    ao lado para iniciar o diagnóstico de vulnerabilidades.
                </div>

                <template v-else>
                    <!-- Resumo Numérico -->
                    <section
                        class="grid grid-cols-2 gap-3 sm:grid-cols-4"
                        aria-label="Resumo da auditoria"
                    >
                        <div
                            class="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
                        >
                            <div class="text-xs font-semibold text-slate-600">
                                Pacotes Lidos
                            </div>
                            <div class="mt-1 text-2xl font-bold text-slate-900">
                                {{ projetoAtual.total_dependencias }}
                            </div>
                            <div class="mt-1 text-xs text-slate-500">
                                {{ projetoAtual.tempo_processamento_ms }} ms
                            </div>
                        </div>
                        <div
                            class="rounded-xl border border-red-200 bg-red-50 p-4"
                        >
                            <div class="text-xs font-semibold text-red-800">
                                Crítico / Alto
                            </div>
                            <div class="mt-1 text-2xl font-bold text-red-900">
                                {{ resumoMetricas.criticoAlto }}
                            </div>
                        </div>
                        <div
                            class="rounded-xl border border-amber-200 bg-amber-50 p-4"
                        >
                            <div class="text-xs font-semibold text-amber-800">
                                Médio
                            </div>
                            <div class="mt-1 text-2xl font-bold text-amber-900">
                                {{ resumoMetricas.medio }}
                            </div>
                        </div>
                        <div
                            class="rounded-xl border border-emerald-200 bg-emerald-50 p-4"
                        >
                            <div class="text-xs font-semibold text-emerald-800">
                                Pacotes Seguros
                            </div>
                            <div
                                class="mt-1 text-2xl font-bold text-emerald-900"
                            >
                                {{ resumoMetricas.seguros }}
                            </div>
                        </div>
                    </section>

                    <!-- Filtros -->
                    <section
                        class="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
                        aria-label="Filtros de vulnerabilidades"
                    >
                        <input
                            v-model="busca"
                            type="search"
                            aria-label="Filtrar por nome do pacote"
                            placeholder="Buscar pacote..."
                            class="min-w-45 flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm focus:border-blue-600 focus:ring-2 focus:ring-blue-200 focus:outline-none"
                        />
                        <select
                            v-model="filtroSeveridade"
                            aria-label="Filtrar por severidade"
                            class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm focus:border-blue-600 focus:outline-none"
                        >
                            <option value="ALL">Todas as severidades</option>
                            <option value="CRITICAL">Crítico</option>
                            <option value="HIGH">Alto</option>
                            <option value="MEDIUM">Médio</option>
                            <option value="LOW">Baixo</option>
                        </select>
                        <label
                            class="inline-flex cursor-pointer items-center gap-2 text-xs font-semibold text-slate-700 select-none"
                        >
                            <input
                                v-model="apenasVulneraveis"
                                type="checkbox"
                                class="rounded border-slate-400 text-blue-600 focus:ring-blue-500"
                            />
                            Apenas vulneráveis
                        </label>
                    </section>

                    <!-- Lista de Dependências -->
                    <section
                        class="space-y-3"
                        aria-label="Dependências analisadas"
                    >
                        <div
                            v-if="dependenciasFiltradas.length === 0"
                            class="rounded-xl border border-emerald-200 bg-emerald-50 p-6 text-center text-sm font-medium text-emerald-900"
                        >
                            Nenhum alerta encontrado com os filtros
                            selecionados.
                        </div>

                        <article
                            v-for="dep in dependenciasFiltradas"
                            :key="dep.id"
                            :class="
                                cardClasses(
                                    maiorSeveridade(dep.vulnerabilidades),
                                )
                            "
                            class="space-y-3 rounded-xl border-l-4 p-5 shadow-sm"
                        >
                            <div
                                class="flex flex-wrap items-center justify-between gap-2"
                            >
                                <div>
                                    <h3
                                        class="text-base font-bold text-slate-900"
                                    >
                                        {{ dep.nome }}
                                        <span
                                            class="ml-1 font-mono text-xs font-normal text-slate-700"
                                            >v{{ dep.versao }}</span
                                        >
                                    </h3>
                                    <div class="mt-1.5 flex flex-wrap gap-2">
                                        <span
                                            class="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 uppercase"
                                        >
                                            {{
                                                dep.escopo === 'prod'
                                                    ? 'Produção'
                                                    : 'Desenvolvimento'
                                            }}
                                        </span>
                                        <span
                                            class="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 uppercase"
                                        >
                                            {{ dep.tipo }}
                                        </span>
                                    </div>
                                </div>

                                <div class="flex items-center gap-2">
                                    <span
                                        v-if="dep.vulnerabilidades.length === 0"
                                        class="rounded-full border border-emerald-300 bg-emerald-100 px-2.5 py-1 text-xs font-bold text-emerald-900 uppercase"
                                    >
                                        Seguro
                                    </span>
                                    <template v-else>
                                        <span
                                            v-if="
                                                maiorSeveridade(
                                                    dep.vulnerabilidades,
                                                )
                                            "
                                            :class="
                                                badgeClasses(
                                                    maiorSeveridade(
                                                        dep.vulnerabilidades,
                                                    )!,
                                                )
                                            "
                                            class="rounded-full border px-2.5 py-1 text-[11px] font-bold uppercase"
                                        >
                                            {{
                                                labelSeveridade[
                                                    maiorSeveridade(
                                                        dep.vulnerabilidades,
                                                    )!
                                                ]
                                            }}
                                        </span>
                                        <button
                                            type="button"
                                            @click="alternarCard(dep.id)"
                                            :aria-expanded="
                                                !!cardsAbertos[dep.id]
                                            "
                                            class="cursor-pointer rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus:ring-2 focus:ring-blue-400 focus:outline-none"
                                        >
                                            {{
                                                cardsAbertos[dep.id]
                                                    ? 'Ocultar falhas'
                                                    : `Mostrar ${dep.vulnerabilidades.length} ${dep.vulnerabilidades.length === 1 ? 'falha' : 'falhas'}`
                                            }}
                                        </button>
                                    </template>
                                </div>
                            </div>

                            <div
                                v-if="
                                    dep.vulnerabilidades.length > 0 &&
                                    cardsAbertos[dep.id]
                                "
                                class="space-y-2 border-t border-black/10 pt-3"
                            >
                                <div
                                    v-for="vuln in ordenarVulnerabilidades(
                                        dep.vulnerabilidades,
                                    )"
                                    :key="vuln.id"
                                    class="rounded-lg border border-slate-200 bg-white p-3.5"
                                >
                                    <div
                                        class="flex items-start justify-between gap-3"
                                    >
                                        <div class="space-y-1">
                                            <div
                                                class="font-mono text-xs font-bold text-slate-900"
                                            >
                                                {{ vuln.cve || vuln.osv_id }}
                                            </div>
                                            <p
                                                class="text-xs leading-relaxed text-slate-700"
                                            >
                                                {{ vuln.resumo }}
                                            </p>
                                            <a
                                                v-if="vuln.referencia_url"
                                                :href="vuln.referencia_url"
                                                target="_blank"
                                                rel="noopener"
                                                class="inline-block text-xs font-semibold text-blue-700 hover:underline"
                                            >
                                                Ver detalhes da CVE →
                                            </a>
                                        </div>
                                        <span
                                            :class="
                                                badgeClasses(vuln.severidade)
                                            "
                                            class="shrink-0 rounded-full border px-2.5 py-1 text-[11px] font-bold uppercase"
                                        >
                                            {{
                                                labelSeveridade[vuln.severidade]
                                            }}
                                            <template
                                                v-if="
                                                    formatCvss(vuln.cvss_score)
                                                "
                                            >
                                                ·
                                                {{
                                                    formatCvss(vuln.cvss_score)
                                                }}</template
                                            >
                                        </span>
                                    </div>
                                </div>
                            </div>
                        </article>
                    </section>
                </template>
            </main>
        </div>
    </div>
</template>
