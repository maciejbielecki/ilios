// The picture of the AI page: which task goes to which model on which provider, and whether the data stays inside
// the network. Built from /ai/routes, /ai/models, /ai/providers, /ai/status and /ai/policy; nothing is invented.

import { Cloud, Server, type LucideIcon } from 'lucide-react';
import { AI_TASKS, type AiPolicy, type AiStatusResponse, type LlmModel, type LlmProvider, type LlmRoute } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { listAnd, t, tn } from '../../i18n';

export const AI_FLOW_COLUMNS = [t('Task'), t('Model and provider')] as const;

/** What each task does, in plain words (the prompts in crates/ilios-ai/src/tasks.rs). */
export const TASK_WORDS: Record<string, { label: string; what: string }> = {
  classification: { label: t('Classify an incident'), what: t('true or false positive, severity') },
  investigation: { label: t('Investigate an incident'), what: t('what happened, key findings') },
  verification: { label: t('Verify an analysis'), what: t('a second opinion') },
  correlation: { label: t('Link related events'), what: t('one attack chain or not') },
  risk_assessment: { label: t('Assess the risk'), what: t('a score from 0 to 100') },
  false_positive: { label: t('Check for a false alarm'), what: t('benign or malicious') },
  explanation: { label: t('Explain an incident'), what: t('in plain language') },
  recommendation: { label: t('Recommend a response'), what: t('steps to take') },
  report: { label: t('Write a report narrative'), what: t('for the reports page') },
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
  ok: t('reachable'),
  failing: t('failing'),
  untested: t('not tested yet'),
  off: t('turned off'),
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

const where = (local: boolean) => (local ? t('local: stays on your network') : t('external: data leaves your network'));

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
      sublabel = t('{what} · no model chosen', { what: w.what });
    } else if (!r.enabled) {
      sublabel = t('{what} · turned off', { what: w.what });
      tone = 'off';
    } else if (!r.usable) {
      sublabel = t('{what} · cannot run now', { what: w.what });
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
        label: i === 0 ? undefined : t('fallback'),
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
    const state = !m.enabled ? t('model turned off') : modelBad ? t('model not available') : STATE_WORDS[st];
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
      sublabel: t('{provider} · {location} · {state} · no task uses it', { provider: providerKindName(p), location: where(p.is_local), state: STATE_WORDS[st] }),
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
  const ok = (txt: string) => routes.find((r) => r.task === txt && r.configured && r.enabled && r.model_id && r.usable);
  return ok('investigation') ?? ok('classification');
}

/** What went wrong lately, in words: failed analyses in the last 24 hours and providers that do not answer. */
export function trouble(providers: readonly LlmProvider[], status?: AiStatusResponse | null): { failed: number; blocked: number; invalid: number; failing: LlmProvider[]; sentence: string } {
  const a = status?.analyses_24h;
  const failed = a?.error ?? 0;
  const blocked = a?.blocked_by_policy ?? 0;
  const invalid = a?.invalid_output ?? 0;
  const failing = providers.filter((p) => p.enabled && providerState(p, status) === 'failing');
  const bits: string[] = [];
  if (failed > 0) bits.push(tn(failed, '{n} analysis failed in the last 24 hours', '{n} analyses failed in the last 24 hours'));
  if (invalid > 0) bits.push(tn(invalid, '{n} answer was unusable', '{n} answers were unusable'));
  if (blocked > 0) bits.push(tn(blocked, '{n} analysis was blocked by the data policy', '{n} analyses were blocked by the data policy'));
  if (failing.length === 1) bits.push(t('provider {name} is not responding', { name: failing[0]!.name }));
  else if (failing.length > 1) {
    const names = failing.slice(0, 3).map((p) => p.name).join(', ');
    bits.push(
      failing.length > 3
        ? tn(failing.length, '{n} provider is not responding ({names} and more)', '{n} providers are not responding ({names} and more)', { names })
        : tn(failing.length, '{n} provider is not responding ({names})', '{n} providers are not responding ({names})', { names }),
    );
  }
  const sentence = bits.length ? `${bits.join('; ').replace(/^./, (c) => c.toUpperCase())}.` : '';
  return { failed, blocked, invalid, failing, sentence };
}

export function aiSummary(input: AiFlowInput & { policy: AiPolicy }): AiSummary {
  const { policy, routes, models, providers, status } = input;
  if (!policy.enabled) {
    return { tone: 'off', text: t('AI is off: incidents are not explained automatically. No incident data is sent to any model.') };
  }
  const entry = trouble(providers, status);
  const action: AiSummary['action'] = entry.failing.length ? { kind: 'providers', label: t('Fix the provider') } : entry.failed + entry.invalid + entry.blocked > 0 ? { kind: 'analyses', label: t('See recent analyses') } : undefined;
  const r = analysisRoute(routes);
  if (!r) {
    const base =
      providers.length === 0
        ? t('AI analysis is on, but no provider is set up, so nothing can be analysed. Add a provider first.')
        : t('AI analysis is on, but no model is chosen for incident analysis, so incidents are not analysed. Route the investigation or classification task to a model.');
    return { tone: 'warn', text: [base, entry.sentence].filter(Boolean).join(' '), action };
  }
  const m = models.find((x) => x.id === r.model_id);
  const p = providers.find((x) => x.id === (m?.provider_id ?? r.provider_id));
  const modelName = m?.display_name || m?.model || r.model || t('a model');
  const local = r.is_local ?? m?.is_local ?? false;
  const kind = p ? providerKindName(p) : (r.provider_name ?? t('a provider'));
  const parts = [
    local
      ? t('AI analysis is on. Incident analysis uses {modelName} on your own {kind} server; nothing leaves your network.', { modelName, kind })
      : t('AI analysis is on. Incident analysis uses {modelName} at {kind}, outside your network: the incident data your data policy allows is sent there.', { modelName, kind }),
  ];
  const sev = policy.auto_analyze_min_severity;
  parts.push(sev ? t('Incidents of {severity} severity and above are analysed automatically.', { severity: SEVERITY_LABEL[normalizeSeverity(sev)] }) : t('Nothing is analysed automatically; use Analyze on an incident.'));
  const unrouted = AI_TASKS.filter((t2) => !routes.some((x) => x.task === t2 && x.configured && x.enabled && x.model_id)).length;
  if (unrouted > 0) parts.push(t('{unrouted} of {total} tasks have no model.', { unrouted, total: AI_TASKS.length }));
  if (entry.sentence) parts.push(entry.sentence);
  const mainFailing = !!p && providerState(p, status) === 'failing';
  const tone: Tone = entry.failed > 0 || mainFailing ? 'bad' : entry.failing.length || entry.invalid || entry.blocked ? 'warn' : 'ok';
  return { tone, text: parts.join(' '), action };
}

/** The sentence above the providers list. */
export function providersSummary(providers: readonly LlmProvider[], status?: AiStatusResponse | null): AiSummary {
  if (providers.length === 0) return { tone: 'warn', text: t('No provider is set up. A provider is the service that runs a model: add one to use AI analysis.') };
  const states = providers.map((p) => providerState(p, status));
  const count = (s: ProviderState) => states.filter((x) => x === s).length;
  const local = providers.filter((p) => p.is_local).length;
  const bits = [tn(providers.length, '{n} provider: {local} on your own network, {external} external.', '{n} providers: {local} on your own network, {external} external.', { local, external: providers.length - local })];
  const state = [
    t('{n} reachable', { n: count('ok') }),
    count('failing') ? t('{n} not responding', { n: count('failing') }) : '',
    count('untested') ? t('{n} not tested yet', { n: count('untested') }) : '',
    count('off') ? t('{n} turned off', { n: count('off') }) : '',
  ]
    .filter(Boolean)
    .join(', ');
  bits.push(`${state.replace(/^./, (c) => c.toUpperCase())}.`);
  if (status?.local_only) bits.push(t('Local-only mode is on, so external providers are not used.'));
  const tone: Tone = count('failing') ? 'bad' : count('untested') ? 'warn' : 'ok';
  return { tone, text: bits.join(' ') };
}

// ---------------------------------------------------------------------------
// Setup as a lifecycle
// ---------------------------------------------------------------------------

export type SetupLabelId = 'provider' | 'model' | 'routing' | 'enable';
export const SETUP_LABEL: Record<SetupLabelId, string> = {
  provider: t('Add a provider'),
  model: t('Test it'),
  routing: t('Route tasks'),
  enable: t('Turn analysis on'),
};

const DATA_WORDS: [keyof AiPolicy['external'], string][] = [
  ['allow_cmdline', t('command lines')],
  ['allow_usernames', t('user names')],
  ['allow_ips', t('IP addresses')],
  ['allow_hostnames', t('host names')],
  ['allow_file_paths', t('file paths')],
  ['allow_raw', t('raw records')],
];

/** The AI policy as two or three sentences: what is analysed automatically, and what may leave the network. */
export function policyWords(policy: AiPolicy): string[] {
  if (!policy.enabled) return [t('AI analysis is off: no incident data is sent to any model.')];
  const out: string[] = [];
  const auto = policy.auto_analyze_min_severity;
  out.push(
    auto
      ? t('Incidents of {severity} severity and above are analysed automatically.', { severity: SEVERITY_LABEL[normalizeSeverity(auto)] })
      : t('Nothing is analysed automatically; an analyst starts it from an incident.'),
  );
  const verify = policy.verify_min_severity;
  if (verify) {
    const severity = SEVERITY_LABEL[normalizeSeverity(verify)];
    out.push(
      policy.verify_with_different_model
        ? t('Verdicts of {severity} severity and above are checked by a second model (a different one).', { severity })
        : t('Verdicts of {severity} severity and above are checked by a second model.', { severity }),
    );
  }
  if (policy.local_only) {
    out.push(t('Only models on your own network are used: nothing leaves it.'));
  } else {
    const ext = policy.external;
    const sent = DATA_WORDS.filter(([k]) => !!ext?.[k]).map(([, w]) => w);
    const held = DATA_WORDS.filter(([k]) => !ext?.[k]).map(([, w]) => w);
    out.push(
      sent.length === 0
        ? t('External providers get no {held}: they are replaced by stand-ins. Secrets are always removed.', { held: listAnd(held) })
        : held.length === 0
          ? t('External providers get every kind of field. Secrets are always removed.')
          : t('External providers may get {sent}; {held} are replaced by stand-ins. Secrets are always removed.', { sent: listAnd(sent), held: listAnd(held) }),
    );
  }
  return out;
}
