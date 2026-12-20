// The picture of the AI page: which task goes to which model on which provider, and whether the data stays inside
// the network. Built from /ai/routes, /ai/models, /ai/providers, /ai/status and /ai/policy; nothing is invented.

import { Cloud, Server, type LucideIcon } from 'lucide-react';
import { AI_TASKS, type AiPolicy, type AiStatusResponse, type LlmModel, type LlmProvider, type LlmRoute } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';

export const AI_FLOW_COLUMNS = ['Task', 'Model and provider'] as const;

/** What each task does, in plain words (the prompts in crates/ilios-ai/src/tasks.rs). */
export const TASK_WORDS: Record<string, { label: string; what: string }> = {
  classification: { label: 'Classify an incident', what: 'true or false positive, severity' },
  investigation: { label: 'Investigate an incident', what: 'what happened, key findings' },
  verification: { label: 'Verify an analysis', what: 'a second opinion' },
  correlation: { label: 'Link related events', what: 'one attack chain or not' },
  risk_assessment: { label: 'Assess the risk', what: 'a score from 0 to 100' },
  false_positive: { label: 'Check for a false alarm', what: 'benign or malicious' },
  explanation: { label: 'Explain an incident', what: 'in plain language' },
  recommendation: { label: 'Recommend a response', what: 'steps to take' },
  report: { label: 'Write a report narrative', what: 'for the reports page' },
};

const KIND_NAME: Record<string, string> = {
  ollama: 'Ollama',
  lmstudio: 'LM Studio',
  vllm: 'vLLM',
  localai: 'LocalAI',
  openai: 'OpenAI',
  anthropic: 'Anthropic',
  openrouter: 'OpenRouter',
  gemini: 'Gemini',
};

/** "Ollama", or the provider's own name for generic kinds. */
export function providerKindName(p: Pick<LlmProvider, 'kind' | 'name'>): string {
  return KIND_NAME[p.kind] ?? p.name;
}

export type ProviderState = 'ok' | 'failing' | 'untested' | 'off';

export function providerState(p: LlmProvider, status?: AiStatusResponse | null): ProviderState {
  if (!p.enabled) return 'off';
  if (status?.breakers?.[p.id]?.open) return 'failing';
  if (p.last_test_ok === false) return 'failing';
  if (p.last_test_ok === true) return 'ok';
  return 'untested';
}

const STATE_WORDS: Record<ProviderState, string> = {
  ok: 'reachable',
  failing: 'failing',
  untested: 'not tested yet',
  off: 'turned off',
};
const STATE_TONE: Record<ProviderState, Tone> = { ok: 'ok', failing: 'bad', untested: 'neutral', off: 'off' };

export interface AiFlowInput {
  routes: readonly LlmRoute[];
  models: readonly LlmModel[];
  providers: readonly LlmProvider[];
  status?: AiStatusResponse | null;
  policy?: Pick<AiPolicy, 'enabled' | 'local_only'> | null;
}

export interface AiFlow {
  nodes: FlowNode[];
  edges: FlowEdge[];
}

const where = (local: boolean) => (local ? 'local: stays on your network' : 'external: data leaves your network');

export function buildAiFlow(input: AiFlowInput): AiFlow {
  const { routes, models, providers, status, policy } = input;
  const modelById = new Map(models.map((m) => [m.id, m]));
  const providerById = new Map(providers.map((p) => [p.id, p]));
  const routeOf = new Map(routes.map((r) => [r.task as string, r]));
  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];
  const usedModels = new Set<string>();
  const usedProviders = new Set<string>();

  for (const task of AI_TASKS) {
    const w = TASK_WORDS[task]!;
    const r = routeOf.get(task);
    let sublabel = w.what;
    let tone: Tone | undefined;
    if (!r || !r.configured || !r.model_id) {
      sublabel = `${w.what} · no model chosen`;
    } else if (!r.enabled) {
      sublabel = `${w.what} · turned off`;
      tone = 'off';
    } else if (!r.usable) {
      sublabel = `${w.what} · cannot run now`;
      tone = 'warn';
    }
    nodes.push({ id: `t:${task}`, label: w.label, sublabel, tone, column: 0, title: task });
    if (!r || !r.configured || !r.enabled) continue;
    const chain = [r.model_id, ...(r.fallback_model_ids ?? [])].filter((x): x is string => !!x);
    chain.forEach((mid, i) => {
      const m = modelById.get(mid);
      if (!m) return;
      usedModels.add(mid);
      usedProviders.add(m.provider_id);
      const refused = !!policy?.local_only && !m.is_local;
      edges.push({
        from: `t:${task}`,
        to: `m:${mid}`,
        label: i === 0 ? undefined : 'fallback',
        dashed: i > 0 || !r.usable || refused,
        muted: i > 0,
        tone: refused ? 'warn' : undefined,
      });
    });
  }

  for (const mid of usedModels) {
    const m = modelById.get(mid)!;
    const p = providerById.get(m.provider_id);
    const st: ProviderState = p ? providerState(p, status) : 'untested';
    const modelBad = m.available === false;
    const off = !m.enabled || st === 'off';
    const tone: Tone = off ? 'off' : modelBad || st === 'failing' ? 'bad' : STATE_TONE[st];
    const state = !m.enabled ? 'model turned off' : modelBad ? 'model not available' : STATE_WORDS[st];
    const icon: LucideIcon = m.is_local ? Server : Cloud;
    nodes.push({
      id: `m:${mid}`,
      label: m.display_name || m.model,
      icon,
      sublabel: `${p ? providerKindName(p) : m.provider_name} · ${where(m.is_local)} · ${state}`,
      tone,
      column: 1,
      title: `${m.provider_name} / ${m.model}`,
    });
  }
  // providers no routed model belongs to: set up but unused
  for (const p of providers) {
    if (usedProviders.has(p.id)) continue;
    const st = providerState(p, status);
    nodes.push({
      id: `p:${p.id}`,
      label: p.name,
      icon: p.is_local ? Server : Cloud,
      sublabel: `${providerKindName(p)} · ${where(p.is_local)} · ${STATE_WORDS[st]} · no task uses it`,
      tone: STATE_TONE[st],
      column: 1,
    });
  }
  return { nodes, edges };
}

// ---------------------------------------------------------------------------
// The lead sentence
// ---------------------------------------------------------------------------

export interface AiSummary {
  tone: Tone;
  text: string;
  /** Where to go to fix what the sentence reports. */
  action?: { kind: 'providers' | 'analyses'; label: string };
}

/** Uses `investigation` when routed, otherwise `classification` (ADMIN_GUIDE 8.2). */
export function analysisRoute(routes: readonly LlmRoute[]): LlmRoute | undefined {
  const ok = (t: string) => routes.find((r) => r.task === t && r.configured && r.enabled && r.model_id && r.usable);
  return ok('investigation') ?? ok('classification');
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** What went wrong lately, in words: failed analyses in the last 24 hours and providers that do not answer. */
export function trouble(providers: readonly LlmProvider[], status?: AiStatusResponse | null): { failed: number; blocked: number; invalid: number; failing: LlmProvider[]; sentence: string } {
  const a = status?.analyses_24h;
  const failed = a?.error ?? 0;
  const blocked = a?.blocked_by_policy ?? 0;
  const invalid = a?.invalid_output ?? 0;
  const failing = providers.filter((p) => p.enabled && providerState(p, status) === 'failing');
  const bits: string[] = [];
  if (failed > 0) bits.push(`${plural(failed, 'analysis', 'analyses')} failed in the last 24 hours`);
  if (invalid > 0) bits.push(`${plural(invalid, 'answer was', 'answers were')} unusable`);
  if (blocked > 0) bits.push(`${plural(blocked, 'analysis was', 'analyses were')} blocked by the data policy`);
  if (failing.length === 1) bits.push(`provider ${failing[0]!.name} is not responding`);
  else if (failing.length > 1) bits.push(`${failing.length} providers are not responding (${failing.slice(0, 3).map((p) => p.name).join(', ')}${failing.length > 3 ? ' and more' : ''})`);
  const sentence = bits.length ? `${bits.join('; ').replace(/^./, (c) => c.toUpperCase())}.` : '';
  return { failed, blocked, invalid, failing, sentence };
}

export function aiSummary(input: AiFlowInput & { policy: AiPolicy }): AiSummary {
  const { policy, routes, models, providers, status } = input;
  if (!policy.enabled) {
    return { tone: 'off', text: 'AI is off: incidents are not explained automatically. No incident data is sent to any model.' };
  }
  const t = trouble(providers, status);
  const action: AiSummary['action'] = t.failing.length ? { kind: 'providers', label: 'Fix the provider' } : t.failed + t.invalid + t.blocked > 0 ? { kind: 'analyses', label: 'See recent analyses' } : undefined;
  const r = analysisRoute(routes);
  if (!r) {
    const base =
      providers.length === 0
        ? 'AI analysis is on, but no provider is set up, so nothing can be analysed. Add a provider first.'
        : 'AI analysis is on, but no model is chosen for incident analysis, so incidents are not analysed. Route the investigation or classification task to a model.';
    return { tone: 'warn', text: [base, t.sentence].filter(Boolean).join(' '), action };
  }
  const m = models.find((x) => x.id === r.model_id);
  const p = providers.find((x) => x.id === (m?.provider_id ?? r.provider_id));
  const modelName = m?.display_name || m?.model || r.model || 'a model';
  const local = r.is_local ?? m?.is_local ?? false;
  const kind = p ? providerKindName(p) : (r.provider_name ?? 'a provider');
  const parts = [
    local
      ? `AI analysis is on. Incident analysis uses ${modelName} on your own ${kind} server; nothing leaves your network.`
      : `AI analysis is on. Incident analysis uses ${modelName} at ${kind}, outside your network: the incident data your data policy allows is sent there.`,
  ];
  const sev = policy.auto_analyze_min_severity;
  parts.push(sev ? `Incidents of ${SEVERITY_LABEL[normalizeSeverity(sev)]} severity and above are analysed automatically.` : 'Nothing is analysed automatically; use Analyze on an incident.');
  const unrouted = AI_TASKS.filter((t2) => !routes.some((x) => x.task === t2 && x.configured && x.enabled && x.model_id)).length;
  if (unrouted > 0) parts.push(`${unrouted} of ${AI_TASKS.length} tasks have no model.`);
  if (t.sentence) parts.push(t.sentence);
  const mainFailing = !!p && providerState(p, status) === 'failing';
  const tone: Tone = t.failed > 0 || mainFailing ? 'bad' : t.failing.length || t.invalid || t.blocked ? 'warn' : 'ok';
  return { tone, text: parts.join(' '), action };
}

/** The sentence above the providers list. */
export function providersSummary(providers: readonly LlmProvider[], status?: AiStatusResponse | null): AiSummary {
  if (providers.length === 0) return { tone: 'warn', text: 'No provider is set up. A provider is the service that runs a model: add one to use AI analysis.' };
  const states = providers.map((p) => providerState(p, status));
  const count = (s: ProviderState) => states.filter((x) => x === s).length;
  const local = providers.filter((p) => p.is_local).length;
  const bits = [`${plural(providers.length, 'provider', 'providers')}: ${local} on your own network, ${providers.length - local} external.`];
  const state = [`${count('ok')} reachable`, count('failing') ? `${count('failing')} not responding` : '', count('untested') ? `${count('untested')} not tested yet` : '', count('off') ? `${count('off')} turned off` : '']
    .filter(Boolean)
    .join(', ');
  bits.push(`${state.replace(/^./, (c) => c.toUpperCase())}.`);
  if (status?.local_only) bits.push('Local-only mode is on, so external providers are not used.');
  const tone: Tone = count('failing') ? 'bad' : count('untested') ? 'warn' : 'ok';
  return { tone, text: bits.join(' ') };
}

// ---------------------------------------------------------------------------
// Setup as a lifecycle
// ---------------------------------------------------------------------------

export type SetupLabelId = 'provider' | 'model' | 'routing' | 'enable';
export const SETUP_LABEL: Record<SetupLabelId, string> = {
  provider: 'Add a provider',
  model: 'Test it',
  routing: 'Route tasks',
  enable: 'Turn analysis on',
};

const DATA_WORDS: [keyof AiPolicy['external'], string][] = [
  ['allow_cmdline', 'command lines'],
  ['allow_usernames', 'user names'],
  ['allow_ips', 'IP addresses'],
  ['allow_hostnames', 'host names'],
  ['allow_file_paths', 'file paths'],
  ['allow_raw', 'raw records'],
];

function listWords(items: string[]): string {
  return items.length <= 1 ? (items[0] ?? '') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/** The AI policy as two or three sentences: what is analysed automatically, and what may leave the network. */
export function policyWords(policy: AiPolicy): string[] {
  if (!policy.enabled) return ['AI analysis is off: no incident data is sent to any model.'];
  const out: string[] = [];
  const auto = policy.auto_analyze_min_severity;
  out.push(
    auto
      ? `Incidents of ${SEVERITY_LABEL[normalizeSeverity(auto)]} severity and above are analysed automatically.`
      : 'Nothing is analysed automatically; an analyst starts it from an incident.',
  );
  const verify = policy.verify_min_severity;
  if (verify) out.push(`Verdicts of ${SEVERITY_LABEL[normalizeSeverity(verify)]} severity and above are checked by a second model${policy.verify_with_different_model ? ' (a different one)' : ''}.`);
  if (policy.local_only) {
    out.push('Only models on your own network are used: nothing leaves it.');
  } else {
    const ext = policy.external;
    const sent = DATA_WORDS.filter(([k]) => !!ext?.[k]).map(([, w]) => w);
    const held = DATA_WORDS.filter(([k]) => !ext?.[k]).map(([, w]) => w);
    out.push(
      sent.length === 0
        ? `External providers get no ${listWords(held)}: they are replaced by stand-ins. Secrets are always removed.`
        : held.length === 0
          ? 'External providers get every kind of field. Secrets are always removed.'
          : `External providers may get ${listWords(sent)}; ${listWords(held)} are replaced by stand-ins. Secrets are always removed.`,
    );
  }
  return out;
}
