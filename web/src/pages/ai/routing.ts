import type { LlmModel, LlmProvider, LlmRoute, RouteWriteBody } from '../../api/types';
import { humanize } from '../../lib/format';
import { t, tid } from '../../i18n';

/** "Risk assessment": the name of an analysis task at the start of a line. */
export function taskName(task: string): string {
  const name = tid(`task.${task}`, humanize(task));
  return name.charAt(0).toUpperCase() + name.slice(1);
}

/** The same inside a sentence; in English this is the id that the API uses. */
export const taskWord = (task: string): string => tid(`task.${task}`, task);

/** Writable part of a route (`PUT /ai/routes/{task}` denies unknown fields). */
export function routeBody(r: LlmRoute): RouteWriteBody {
  return {
    enabled: r.enabled,
    model_id: r.model_id,
    fallback_model_ids: r.fallback_model_ids,
    temperature: r.temperature,
    max_output_tokens: r.max_output_tokens,
  };
}

/** True when the draft differs from the stored route in a writable field. */
export function routeChanged(draft: LlmRoute, stored: LlmRoute): boolean {
  // The temperature is compared as displayed (two decimals): the server stores a
  // 32-bit float, so 0.1 comes back as 0.10000000149011612.
  const norm = (r: LlmRoute) => ({ ...routeBody(r), temperature: displayTemperature(r.temperature) });
  return JSON.stringify(norm(draft)) !== JSON.stringify(norm(stored));
}

/** Temperature as written in the input: always two decimals with a dot, whatever the browser locale. */
export function formatTemperature(ms: number): string {
  return displayTemperature(ms).toFixed(2);
}

/**
 * Parse what the user typed into the temperature field. Accepts "," or "." as the
 * decimal separator; returns null (with the reason) when it is not a number in 0..2
 * in steps of 0.05.
 */
export function parseTemperature(text: string): { value: number } | { error: string } {
  const txt = text.trim().replace(',', '.');
  const bad = { error: t('Enter a value between 0 and 2 in steps of 0.05, for example 0.20.') };
  if (!/^\d*\.?\d+$|^\d+\.$/.test(txt)) return bad;
  const v = Number(txt);
  if (!Number.isFinite(v) || v < 0 || v > 2) return bad;
  if (Math.abs(v * 20 - Math.round(v * 20)) > 1e-6) return bad;
  return { value: Math.round(v * 100) / 100 };
}

/** Temperature as shown in the input: two decimals, no float noise. */
export function displayTemperature(ms: number): number {
  return Number.isFinite(ms) ? Math.round(ms * 100) / 100 : 0;
}

/**
 * The verification task must use a model other than the other enabled tasks
 * when the policy "Verify with a different model" is on. Returns the other
 * tasks that share the verification task's primary model (empty = no problem).
 */
export function verificationConflicts(rows: LlmRoute[]): string[] {
  const v = rows.find((r) => r.task === 'verification');
  if (!v || !v.enabled || v.model_id === null) return [];
  return rows.filter((r) => r.task !== 'verification' && r.enabled && r.model_id === v.model_id).map((r) => r.task);
}

/**
 * The tasks whose draft differs from the server state, in server order.
 * `drafts` holds only rows the user touched; untouched rows are never sent.
 */
export function dirtyRoutes(stored: LlmRoute[], drafts: Record<string, LlmRoute>): LlmRoute[] {
  const out: LlmRoute[] = [];
  for (const s of stored) {
    const d = drafts[s.task];
    if (d && routeChanged(d, s)) out.push(d);
  }
  return out;
}

/**
 * "Use one model for all tasks": every task gets `modelId` as its primary
 * model; the model is dropped from that task's fallbacks. A task's on/off state
 * is kept unless `enableAll` is set (then every task is switched on).
 * Tasks listed in `keep` are returned unchanged (verification, when the policy
 * requires it to use a different model).
 */
export function applyOneModel(current: LlmRoute[], modelId: string, keep: string[] = [], enableAll = false): LlmRoute[] {
  return current.map((r) =>
    keep.includes(r.task)
      ? r
      : {
          ...r,
          enabled: enableAll ? true : r.enabled,
          model_id: modelId,
          fallback_model_ids: r.fallback_model_ids.filter((id) => id !== modelId),
        },
  );
}

export function modelLabel(m: LlmModel, providers: Map<string, LlmProvider>): string {
  const prov = m.provider_name || providers.get(m.provider_id)?.name || m.provider_id.slice(0, 8);
  const flags = [m.is_local ? t('local') : t('external'), !m.enabled ? t('disabled') : null, m.available === false ? t('unavailable') : null].filter(Boolean);
  return `${prov} / ${m.display_name || m.model}${flags.length ? ` (${flags.join(', ')})` : ''}`;
}

// ---------------------------------------------------------------------------
// Setup guide
// ---------------------------------------------------------------------------

export type SetupStepId = 'provider' | 'model' | 'routing' | 'enable';

export interface SetupStep {
  id: SetupStepId;
  title: string;
  hint: string;
  done: boolean;
}

/**
 * The four things that must be in place before AI analysis can run, in the
 * order they are done. All done = analysis is usable (the guide disappears).
 */
export function setupSteps(input: { providers: number; models: LlmModel[]; routes: LlmRoute[]; enabled: boolean }): SetupStep[] {
  return [
    {
      id: 'provider',
      title: t('Add a provider'),
      hint: t('A provider is the service that runs the model: a local runtime such as Ollama, or an external API.'),
      done: input.providers > 0,
    },
    {
      id: 'model',
      title: t('Have at least one available model'),
      hint: t('Use “Refresh models” on the provider to discover its models, or add one by hand.'),
      done: input.models.some((m) => m.enabled && m.available !== false),
    },
    {
      id: 'routing',
      title: t('Choose the model for analysis tasks'),
      hint: t('Pick which model answers each kind of task. One model for all tasks is fine to start with.'),
      done: input.routes.some((r) => r.enabled && r.model_id !== null),
    },
    {
      id: 'enable',
      title: t('Turn AI analysis on'),
      hint: t('Until it is on, no incident data is sent to any model.'),
      done: input.enabled,
    },
  ];
}
