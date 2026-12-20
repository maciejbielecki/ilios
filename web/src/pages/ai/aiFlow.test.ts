import { describe, expect, it } from 'vitest';
import type { AiPolicy, AiStatusResponse, LlmModel, LlmProvider, LlmRoute } from '../../api/types';
import modelsJson from '../../test/fixtures/ai/models.json';
import policyJson from '../../test/fixtures/ai/policy.json';
import providersJson from '../../test/fixtures/ai/providers.json';
import routesJson from '../../test/fixtures/ai/routes.json';
import statusJson from '../../test/fixtures/ai/status.json';
import { aiSummary, analysisRoute, buildAiFlow, providersSummary, providerState, policyWords } from './aiFlow';

const routes = routesJson as unknown as LlmRoute[];
const models = modelsJson as unknown as LlmModel[];
const providers = providersJson as unknown as LlmProvider[];
const status = statusJson as unknown as AiStatusResponse;
const policy = policyJson as unknown as AiPolicy;
const base = { routes, models, providers, status, policy };

describe('buildAiFlow', () => {
  it('lists every task; a routed task leads to its model, a fallback is dashed', () => {
    const g = buildAiFlow(base);
    expect(g.nodes.filter((n) => n.column === 0)).toHaveLength(9);
    const cls = routes.find((r) => r.task === 'classification')!;
    const primary = g.edges.find((e) => e.from === 't:classification' && e.to === `m:${cls.model_id}`)!;
    expect(primary.dashed).toBeFalsy();
    const fb = g.edges.find((e) => e.from === 't:classification' && e.to === `m:${cls.fallback_model_ids[0]}`)!;
    expect(fb).toMatchObject({ dashed: true, muted: true, label: 'fallback' });
  });

  it('a task without a model has no edge and says so', () => {
    const g = buildAiFlow(base);
    const unrouted = routes.find((r) => !r.configured || !r.model_id);
    if (unrouted) {
      expect(g.edges.some((e) => e.from === `t:${unrouted.task}`)).toBe(false);
      expect(g.nodes.find((n) => n.id === `t:${unrouted.task}`)!.sublabel).toContain('no model chosen');
    }
    const none = buildAiFlow({ ...base, routes: [] });
    expect(none.edges).toEqual([]);
    expect(none.nodes.find((n) => n.id === 't:report')!.sublabel).toContain('no model chosen');
  });

  it('a provider no routed model uses is drawn unconnected, and a failing one is bad', () => {
    const g = buildAiFlow({ ...base, routes: [] });
    const ext = providers.find((p) => !p.is_local)!;
    const n = g.nodes.find((x) => x.id === `p:${ext.id}`)!;
    expect(n.sublabel).toContain('no task uses it');
    expect(n.sublabel).toContain('external: data leaves your network');
    expect(n.tone).toBe('bad');
  });

  it('local models say they stay on the network; local-only mode refuses an external one (warn edge)', () => {
    const ext = providers.find((p) => !p.is_local)!;
    const extModel = { ...models[0]!, id: 'mx', provider_id: ext.id, is_local: false, model: 'big', display_name: 'big' } as LlmModel;
    const r = { ...routes[0]!, task: 'report', model_id: 'mx', fallback_model_ids: [], is_local: false } as LlmRoute;
    const g = buildAiFlow({ ...base, models: [...models, extModel], routes: [r], policy: { ...policy, local_only: true } });
    expect(g.nodes.find((n) => n.id === 'm:mx')!.sublabel).toContain('external: data leaves your network');
    expect(g.edges.find((e) => e.to === 'm:mx')).toMatchObject({ dashed: true, tone: 'warn' });
  });

  it('provider state: breaker, failed test, ok, untested, off', () => {
    const p = providers.find((x) => x.last_test_ok === true)!;
    expect(providerState(p)).toBe('ok');
    expect(providerState({ ...p, last_test_ok: null })).toBe('untested');
    expect(providerState({ ...p, enabled: false })).toBe('off');
    expect(providerState(p, { ...status, breakers: { [p.id]: { open: true, consecutive_failures: 5 } } })).toBe('failing');
  });
});

describe('aiSummary', () => {
  const ollama = { ...providers.find((p) => p.is_local)!, kind: 'ollama', name: 'lab' };
  const m = { ...models.find((x) => x.provider_id === ollama.id)!, display_name: 'qwen2.5' };
  const route = { ...routes[0]!, task: 'investigation', model_id: m.id, provider_id: ollama.id, is_local: true, usable: true } as LlmRoute;

  it('off', () => {
    expect(aiSummary({ ...base, policy: { ...policy, enabled: false } })).toEqual({ tone: 'off', text: 'AI is off: incidents are not explained automatically. No incident data is sent to any model.' });
  });
  it('on with a local model', () => {
    const s = aiSummary({ ...base, providers: [ollama], models: [m], routes: [route], policy: { ...policy, enabled: true, auto_analyze_min_severity: 'high' } });
    expect(s.text).toContain('AI analysis is on. Incident analysis uses qwen2.5 on your own Ollama server; nothing leaves your network.');
    expect(s.text).toContain('High severity and above are analysed automatically');
    expect(s.tone).toBe('ok');
  });
  it('on with an external model says where the data goes', () => {
    const s = aiSummary({ ...base, providers: [{ ...ollama, kind: 'openai', is_local: false }], models: [{ ...m, is_local: false }], routes: [{ ...route, is_local: false }], policy: { ...policy, enabled: true } });
    expect(s.text).toContain('at OpenAI, outside your network');
  });
  it('on but nothing routed / nothing set up', () => {
    expect(aiSummary({ ...base, routes: [], policy: { ...policy, enabled: true } }).text).toContain('no model is chosen');
    const none = aiSummary({ ...base, routes: [], providers: [], models: [], policy: { ...policy, enabled: true } });
    expect(none.text).toContain('no provider is set up');
    expect(none.tone).toBe('warn');
  });
  it('investigation wins over classification', () => {
    expect(analysisRoute([{ ...route, task: 'classification' } as LlmRoute, route])!.task).toBe('investigation');
  });
});

describe('trouble and the tone of the sentence', () => {
  const ollama = { ...providers.find((p) => p.is_local)!, kind: 'ollama', name: 'lab', last_test_ok: true };
  const m = { ...models.find((x) => x.provider_id === ollama.id)!, display_name: 'qwen2.5' };
  const route = { ...routes[0]!, task: 'investigation', model_id: m.id, provider_id: ollama.id, is_local: true, usable: true } as LlmRoute;
  const ext = { ...providers.find((p) => !p.is_local)!, name: 'fi-c-external', last_test_ok: false };
  const on = { ...policy, enabled: true };
  const st = (a: Partial<AiStatusResponse['analyses_24h']>): AiStatusResponse => ({ ...status, breakers: {}, analyses_24h: { ok: 4, error: 0, blocked_by_policy: 0, invalid_output: 0, ...a } });
  const run = (a: Partial<AiStatusResponse['analyses_24h']>, provs = [ollama]) => aiSummary({ routes: [route], models: [m], providers: provs, status: st(a), policy: on });

  it.each([
    [{}, [ollama], 'ok', undefined, null],
    [{ error: 2 }, [ollama], 'bad', 'analyses', '2 analyses failed in the last 24 hours.'],
    [{ error: 1 }, [ollama], 'bad', 'analyses', '1 analysis failed in the last 24 hours.'],
    [{}, [ollama, ext], 'warn', 'providers', 'Provider fi-c-external is not responding.'],
    [{ error: 2 }, [ollama, ext], 'bad', 'providers', '2 analyses failed in the last 24 hours; provider fi-c-external is not responding.'],
    [{ blocked_by_policy: 3 }, [ollama], 'warn', 'analyses', '3 analyses were blocked by the data policy.'],
    [{ invalid_output: 1 }, [ollama], 'warn', 'analyses', '1 answer was unusable.'],
  ] as const)('%j with %#', (a, provs, tone, action, text) => {
    const s = run(a, [...provs]);
    expect(s.tone).toBe(tone);
    expect(s.action?.kind).toBe(action);
    if (text) expect(s.text).toContain(text);
    else expect(s.text).not.toMatch(/failed|not responding/);
  });

  it('the main provider failing is bad even without failed analyses', () => {
    const s = run({}, [{ ...ollama, last_test_ok: false }]);
    expect(s.tone).toBe('bad');
    expect(s.action).toEqual({ kind: 'providers', label: 'Fix the provider' });
  });

  it('when AI is off nothing about trouble is said', () => {
    expect(aiSummary({ routes: [route], models: [m], providers: [ollama, ext], status: st({ error: 5 }), policy: { ...policy, enabled: false } }).tone).toBe('off');
  });
});

describe('providersSummary', () => {
  it('counts states and where they run', () => {
    const a = { ...providers[0]!, id: 'a', is_local: true, enabled: true, last_test_ok: true };
    const b = { ...providers[0]!, id: 'b', is_local: false, enabled: true, last_test_ok: false };
    const s = providersSummary([a, b], status);
    expect(s.tone).toBe('bad');
    expect(s.text).toBe('2 providers: 1 on your own network, 1 external. 1 reachable, 1 not responding.');
    expect(providersSummary([], status).tone).toBe('warn');
    expect(providersSummary([a], { ...status, local_only: true }).text).toContain('Local-only mode is on');
  });
});

describe('policyWords', () => {
  const base = { enabled: true, local_only: false, auto_analyze_min_severity: 'high', verify_min_severity: null, verify_with_different_model: false, external: { allow_cmdline: false, allow_usernames: false, allow_ips: true, allow_hostnames: false, allow_file_paths: false, allow_raw: false }, local: {} } as unknown as AiPolicy;
  it('off: one sentence', () => {
    expect(policyWords({ ...base, enabled: false })).toEqual(['AI analysis is off: no incident data is sent to any model.']);
  });
  it('on: automatic severity and what external providers get', () => {
    const w = policyWords(base);
    expect(w[0]).toContain('High severity and above are analysed automatically');
    expect(w[1]).toContain('may get IP addresses');
    expect(w[1]).toContain('replaced by stand-ins');
  });
  it('local-only says nothing leaves; no auto-analysis is said too', () => {
    const w = policyWords({ ...base, local_only: true, auto_analyze_min_severity: null });
    expect(w[0]).toContain('Nothing is analysed automatically');
    expect(w[1]).toContain('nothing leaves it');
  });
});
