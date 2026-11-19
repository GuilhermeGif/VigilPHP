<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import type { ProjetoDetalhado, ProjetoResumo, Severidade } from '@/types/audit';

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

const filtroSeveridade = ref<string>('ALL');
const apenasVulneraveis = ref<boolean>(true);
const busca = ref<string>('');

const pesoSeveridade: Record<Severidade, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    UNKNOWN: 1,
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
        },
    });
}

function selecionarProjeto(id: number) {
    router.get('/', { projeto: id }, { preserveScroll: true });
}

const resumoMetricas = computed(() => {
    const deps = props.projetoAtual?.dependencias ?? [];
    const todasVulns = deps.flatMap((d) => d.vulnerabilidades);

    return {
        criticoAlto: todasVulns.filter((v) => v.severidade === 'CRITICAL' || v.severidade === 'HIGH').length,
        medio: todasVulns.filter((v) => v.severidade === 'MEDIUM').length,
        baixoOutros: todasVulns.filter((v) => v.severidade === 'LOW' || v.severidade === 'UNKNOWN').length,
        seguros: deps.filter((d) => d.vulnerabilidades.length === 0).length,
    };
});

const dependenciasFiltradas = computed(() => {
    const deps = props.projetoAtual?.dependencias ?? [];

    return deps
        .filter((dep) => {
            if (apenasVulneraveis.value && dep.vulnerabilidades.length === 0) return false;
            if (busca.value && !dep.nome.toLowerCase().includes(busca.value.toLowerCase())) return false;
            if (filtroSeveridade.value !== 'ALL') {
                return dep.vulnerabilidades.some((v) => v.severidade === filtroSeveridade.value);
            }
            return true;
        })
        .sort((a, b) => {
            const maxA = Math.max(0, ...a.vulnerabilidades.map((v) => pesoSeveridade[v.severidade]));
            const maxB = Math.max(0, ...b.vulnerabilidades.map((v) => pesoSeveridade[v.severidade]));
            return maxB - maxA;
        });
});

function cardClasses(severidade?: Severidade): string {
    if (!severidade) return 'bg-emerald-50 border-emerald-500';
    if (severidade === 'CRITICAL' || severidade === 'HIGH') return 'bg-red-50 border-red-600';
    if (severidade === 'MEDIUM') return 'bg-amber-50 border-amber-500';
    return 'bg-slate-50 border-slate-400';
}

function badgeClasses(severidade: Severidade): string {
    if (severidade === 'CRITICAL' || severidade === 'HIGH') return 'bg-red-100 text-red-800 border-red-300';
    if (severidade === 'MEDIUM') return 'bg-amber-100 text-amber-800 border-amber-300';
    return 'bg-slate-200 text-slate-700 border-slate-300';
}
</script>

<template>
    <Head title="VigilPHP — Gestão de Risco em Dependências" />

    <div class="min-h-screen bg-slate-100 text-slate-900 py-8 px-4">
        <div class="max-w-6xl mx-auto space-y-6">
            <!-- Cabeçalho -->
            <header class="flex flex-col md:flex-row md:items-center md:justify-between gap-4 bg-white p-6 rounded-xl shadow-sm border border-slate-200">
                <div>
                    <h1 class="text-2xl font-bold tracking-tight text-slate-900">VigilPHP</h1>
                    <p class="text-sm text-slate-600">
                        Análise de Composição de Software (SCA) para projetos PHP via <code class="font-mono text-xs bg-slate-100 px-1.5 py-0.5 rounded">composer.lock</code> e API OSV
                    </p>
                </div>

                <div v-if="projetoAtual" class="flex items-center gap-3">
                    <a
                        :href="`/auditorias/${projetoAtual.id}/relatorio`"
                        class="inline-flex items-center px-4 py-2 text-sm font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 transition"
                    >
                        Exportar Relatório (JSON)
                    </a>
                </div>
            </header>

            <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <!-- Coluna Esquerda: Upload + Histórico -->
                <aside class="space-y-6">
                    <!-- Formulário de Upload (RF01) -->
                    <form @submit.prevent="submitAudit" class="bg-white p-6 rounded-xl shadow-sm border border-slate-200 space-y-4">
                        <h2 class="text-base font-semibold text-slate-800">Nova Auditoria</h2>

                        <div>
                            <label class="block text-xs font-medium text-slate-700 mb-1">Nome do Projeto</label>
                            <input
                                v-model="form.nome"
                                type="text"
                                placeholder="Ex: E-commerce Legado (Teste)"
                                required
                                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
                            />
                            <p v-if="form.errors.nome" class="text-xs text-red-600 mt-1">{{ form.errors.nome }}</p>
                        </div>

                        <div>
                            <label class="block text-xs font-medium text-slate-700 mb-1">Arquivo composer.lock</label>
                            <input
                                type="file"
                                accept=".lock,.json"
                                required
                                @change="onFileChange"
                                class="block w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:font-semibold file:bg-blue-50 file:text-blue-700 hover:file:bg-blue-100"
                            />
                            <p v-if="form.errors.lockfile" class="text-xs text-red-600 mt-1">{{ form.errors.lockfile }}</p>
                        </div>

                        <button
                            type="submit"
                            :disabled="form.processing"
                            class="w-full bg-blue-600 text-white font-semibold text-sm py-2.5 rounded-lg hover:bg-blue-700 disabled:opacity-50 transition"
                        >
                            {{ form.processing ? 'Consultando API OSV...' : 'Executar Auditoria' }}
                        </button>
                    </form>

                    <!-- Histórico no MariaDB -->
                    <div class="bg-white p-6 rounded-xl shadow-sm border border-slate-200">
                        <h2 class="text-base font-semibold text-slate-800 mb-3">Histórico de Auditorias</h2>
                        <p v-if="projetos.length === 0" class="text-xs text-slate-500">Nenhuma auditoria registrada.</p>
                        <ul v-else class="space-y-2">
                            <li v-for="proj in projetos" :key="proj.id">
                                <button
                                    type="button"
                                    @click="selecionarProjeto(proj.id)"
                                    :class="[
                                        'w-full text-left p-3 rounded-lg border text-xs transition',
                                        projetoAtual?.id === proj.id
                                            ? 'border-blue-500 bg-blue-50'
                                            : 'border-slate-200 hover:bg-slate-50',
                                    ]"
                                >
                                    <div class="font-semibold text-slate-900">{{ proj.nome }}</div>
                                    <div class="text-slate-600 mt-0.5 flex justify-between">
                                        <span>{{ proj.total_dependencias }} pacotes</span>
                                        <span :class="proj.total_vulnerabilidades > 0 ? 'text-red-600 font-bold' : 'text-emerald-600 font-bold'">
                                            {{ proj.total_vulnerabilidades }} falhas
                                        </span>
                                    </div>
                                </button>
                            </li>
                        </ul>
                    </div>
                </aside>

                <!-- Coluna Direita: Dashboard Visual -->
                <main class="lg:col-span-2 space-y-6">
                    <div v-if="!projetoAtual" class="bg-white p-12 rounded-xl shadow-sm border border-slate-200 text-center text-slate-500">
                        Envie um arquivo <code class="font-mono bg-slate-100 px-1.5 py-0.5 rounded">composer.lock</code> ao lado para iniciar o diagnóstico de vulnerabilidades.
                    </div>

                    <template v-else>
                        <!-- Cards de Métricas (CVSS + Desempenho) -->
                        <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
                            <div class="bg-white p-4 rounded-xl border border-slate-200 shadow-sm">
                                <div class="text-xs text-slate-500">Pacotes Lidos</div>
                                <div class="text-2xl font-bold text-slate-900">{{ projetoAtual.total_dependencias }}</div>
                                <div class="text-[11px] text-slate-400 mt-1">{{ projetoAtual.tempo_processamento_ms }} ms</div>
                            </div>
                            <div class="bg-red-50 p-4 rounded-xl border border-red-200">
                                <div class="text-xs text-red-700 font-medium">Crítico / Alto</div>
                                <div class="text-2xl font-bold text-red-800">{{ resumoMetricas.criticoAlto }}</div>
                            </div>
                            <div class="bg-amber-50 p-4 rounded-xl border border-amber-200">
                                <div class="text-xs text-amber-700 font-medium">Médio</div>
                                <div class="text-2xl font-bold text-amber-800">{{ resumoMetricas.medio }}</div>
                            </div>
                            <div class="bg-emerald-50 p-4 rounded-xl border border-emerald-200">
                                <div class="text-xs text-emerald-700 font-medium">Pacotes Seguros</div>
                                <div class="text-2xl font-bold text-emerald-800">{{ resumoMetricas.seguros }}</div>
                            </div>
                        </div>

                        <!-- Filtros (Combate à fadiga de alertas) -->
                        <div class="bg-white p-4 rounded-xl border border-slate-200 shadow-sm flex flex-wrap items-center gap-3">
                            <input
                                v-model="busca"
                                type="text"
                                placeholder="Filtrar pacote..."
                                class="flex-1 min-w-[180px] rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
                            />
                            <select v-model="filtroSeveridade" class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm">
                                <option value="ALL">Todas as severidades</option>
                                <option value="CRITICAL">Crítico</option>
                                <option value="HIGH">Alto</option>
                                <option value="MEDIUM">Médio</option>
                                <option value="LOW">Baixo</option>
                            </select>
                            <label class="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                                <input v-model="apenasVulneraveis" type="checkbox" class="rounded border-slate-300" />
                                Mostrar apenas vulneráveis
                            </label>
                        </div>

                        <!-- Lista de Dependências e CVEs -->
                        <div class="space-y-3">
                            <div
                                v-if="dependenciasFiltradas.length === 0"
                                class="bg-emerald-50 border border-emerald-200 text-emerald-800 p-6 rounded-xl text-center font-medium text-sm"
                            >
                                Nenhum alerta encontrado com os filtros selecionados.
                            </div>

                            <div
                                v-for="dep in dependenciasFiltradas"
                                :key="dep.id"
                                :class="cardClasses(dep.vulnerabilidades[0]?.severidade)"
                                class="p-5 rounded-xl border-l-4 shadow-sm space-y-3"
                            >
                                <div class="flex flex-wrap items-center justify-between gap-2">
                                    <div>
                                        <h3 class="font-bold text-slate-900">
                                            {{ dep.nome }}
                                            <span class="font-mono text-xs font-normal text-slate-600 ml-1">v{{ dep.versao }}</span>
                                        </h3>
                                        <div class="flex gap-2 mt-1">
                                            <span class="text-[11px] uppercase px-2 py-0.5 rounded bg-white/80 border border-slate-300 text-slate-700">
                                                {{ dep.escopo }}
                                            </span>
                                            <span class="text-[11px] uppercase px-2 py-0.5 rounded bg-white/80 border border-slate-300 text-slate-700">
                                                {{ dep.tipo }}
                                            </span>
                                        </div>
                                    </div>
                                    <span v-if="dep.vulnerabilidades.length === 0" class="text-xs font-bold uppercase px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800">
                                        Seguro
                                    </span>
                                </div>

                                <div v-if="dep.vulnerabilidades.length > 0" class="space-y-2 pt-2 border-t border-black/10">
                                    <div v-for="vuln in dep.vulnerabilidades" :key="vuln.id" class="bg-white/80 p-3 rounded-lg border border-black/5">
                                        <div class="flex items-start justify-between gap-3">
                                            <div class="space-y-1">
                                                <div class="text-xs font-mono font-bold text-slate-800">
                                                    {{ vuln.cve || vuln.osv_id }}
                                                </div>
                                                <p class="text-xs text-slate-700 leading-relaxed">{{ vuln.resumo }}</p>
                                                <a
                                                    v-if="vuln.referencia_url"
                                                    :href="vuln.referencia_url"
                                                    target="_blank"
                                                    class="inline-block text-xs font-semibold text-blue-600 hover:underline"
                                                >
                                                    Ver detalhes da CVE →
                                                </a>
                                            </div>
                                            <span :class="badgeClasses(vuln.severidade)" class="shrink-0 text-[11px] font-bold uppercase px-2.5 py-1 rounded-full border">
                                                {{ vuln.severidade }}
                                            </span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </template>
                </main>
            </div>
        </div>
    </div>
</template>
