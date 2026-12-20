import { describe, expect, it } from 'vitest';
import type { LlmModel, LlmRoute } from '../../api/types';
import routesJson from '../../test/fixtures/ai/routes.json';
import modelsJson from '../../test/fixtures/ai/models.json';
import { applyOneModel, dirtyRoutes, displayTemperature, formatTemperature, parseTemperature, routeChanged, setupSteps, verificationConflicts } from './routing';

const routes = routesJson as unknown as LlmRoute[];
const models = modelsJson as unknown as LlmModel[];

describe('routing helpers', () => {
  it('dirtyRoutes returns only drafts that differ from the server', () => {
    const report = routes.find((r) => r.task === 'report')!;
    const same = routes.find((r) => r.task === 'classification')!;
    const drafts = { report: { ...report, temperature: 0.9 }, classification: { ...same } };
    expect(dirtyRoutes(routes, drafts).map((r) => r.task)).toEqual(['report']);
    expect(routeChanged({ ...report }, report)).toBe(false);
  });

  it('applyOneModel sets the model on every task and removes it from fallbacks', () => {
    const [small, large] = [models.find((m) => m.model === 'mock-small')!, models.find((m) => m.model === 'mock-large')!];
    const out = applyOneModel(routes, large.id);
    expect(out).toHaveLength(routes.length);
    expect(out.every((r) => r.model_id === large.id)).toBe(true);
    expect(out.map((r) => r.enabled)).toEqual(routes.map((r) => r.enabled));
    expect(applyOneModel(routes, large.id, [], true).every((r) => r.enabled)).toBe(true);
    expect(out.every((r) => !r.fallback_model_ids.includes(large.id))).toBe(true);
    expect(out.find((r) => r.task === 'classification')!.fallback_model_ids).toEqual([]);
    expect(small.id).not.toBe(large.id);
  });

  it('applyOneModel leaves the kept tasks unchanged', () => {
    const large = models.find((m) => m.model === 'mock-large')!;
    const out = applyOneModel(routes, large.id, ['verification']);
    expect(out.find((r) => r.task === 'verification')).toBe(routes.find((r) => r.task === 'verification'));
    expect(out.find((r) => r.task === 'report')!.model_id).toBe(large.id);
  });

  it('formats and parses temperatures independently of the locale', () => {
    expect(formatTemperature(0.2)).toBe('0.20');
    expect(formatTemperature(0.20000000298023224)).toBe('0.20');
    expect(formatTemperature(2)).toBe('2.00');
    expect(parseTemperature('0,2')).toEqual({ value: 0.2 });
    expect(parseTemperature('0.25')).toEqual({ value: 0.25 });
    expect(parseTemperature('1.')).toEqual({ value: 1 });
    for (const bad of ['', 'abc', '2.5', '-0.1', '0.33', '1,2,3']) expect(parseTemperature(bad)).toHaveProperty('error');
  });

  it('verificationConflicts lists the other enabled tasks on the verification model', () => {
    const v = routes.find((r) => r.task === 'verification')!;
    expect(verificationConflicts(routes)).toEqual([]);
    const same = routes.map((r) => (r.task === 'verification' ? { ...v, model_id: routes[0]!.model_id } : r));
    expect(verificationConflicts(same)).toContain('classification');
    expect(verificationConflicts(same.map((r) => (r.task === 'verification' ? { ...r, enabled: false } : r)))).toEqual([]);
  });

  it('rounds the temperature for display and does not count rounding as a change', () => {
    expect(displayTemperature(0.20000000298023224)).toBe(0.2);
    const r = routes.find((x) => x.task === 'report')!;
    expect(routeChanged({ ...r, temperature: 0.1 }, r)).toBe(false);
    expect(routeChanged({ ...r, temperature: 0.15 }, r)).toBe(true);
  });

  it('setupSteps reports done state per step', () => {
    const none = setupSteps({ providers: 0, models: [], routes: [], enabled: false });
    expect(none.map((s) => s.done)).toEqual([false, false, false, false]);
    const ok = setupSteps({ providers: 1, models, routes, enabled: true });
    expect(ok.every((s) => s.done)).toBe(true);
    const unavailable = setupSteps({ providers: 1, models: models.map((m) => ({ ...m, available: false })), routes, enabled: true });
    expect(unavailable.find((s) => s.id === 'model')!.done).toBe(false);
  });
});
