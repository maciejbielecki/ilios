// Module settings while a collection profile applies: what is shown, and what is stored.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, ModuleCatalogEntry, ModuleConfig, SystemRecord } from '../../api/types';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { resetUrlStatePending } from '../../lib/urlState';
import { collectorVerdict } from '../events/eventCollectors';
import { type AppliedProfiles, withChanges } from './layers';
import { effectiveEnabled, levelState } from './levels';
import ModulesPage from './ModulesPage';
import { inheritedPolicyValue } from './PolicyTab';

const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
const SYS = { id: 's1', name: 'Web shop' } as SystemRecord;
const AGENT = { id: 'a1', system_id: 's1', name: 'web-01', hostname: 'web-01', os_family: 'linux', modules: [] } as unknown as Agent;
const entry = {
  manifest: {
    id: 'agent.metrics', name: 'Metrics', version: '1.0.0', description: '', kind: 'agent', platforms: [], dependencies: [],
    config_schema: { type: 'object', properties: { interval_secs: { type: 'integer', default: 60 }, processes: { type: 'boolean', default: true }, top: { type: 'integer', default: 10 } } },
    default_settings: { interval_secs: 60, processes: true, top: 10 }, enabled_by_default: true, capabilities: [], permissions: [], docs: '',
  },
  agents_reporting: 1, capability_summary: {},
} as unknown as ModuleCatalogEntry;
const minimal = {
  id: 'minimal', name: 'Minimal', description: '', version: 1, policy: { buffer_max_mb: 1024 },
  modules: { 'agent.metrics': { enabled: true, settings: { interval_secs: 300, processes: false } }, 'linux.process': { enabled: false, settings: {} } },
};
const assigned = (scope_type: 'global' | 'system' | 'agent', scope_id: string | null) =>
  ({ scope_type, scope_id, scope_name: null, profile: 'minimal', version: 1, newer_version: null, applied_by: null, applied_at: '2026-12-20T10:00:00Z' }) as const;
const applied = (...assignments: ReturnType<typeof assigned>[]): AppliedProfiles => ({ profiles: [minimal], assignments });
const saved = (settings: Record<string, unknown>): ModuleConfig => ({ id: 'c1', scope_type: 'global', scope_id: null, module_id: 'agent.metrics', enabled: true, settings, updated_at: '2026-12-20T10:00:00Z' });

const routes = (configs: ModuleConfig[] = []): MockRoute[] => [
  { path: '/module-catalog', body: page([entry]) },
  { path: '/systems', body: page([SYS]) },
  { path: '/agents', body: page([AGENT]) },
  { path: '/agents/a1', body: AGENT },
  { path: '/module-configs', body: page(configs) },
  { path: '/collection-profiles', body: page([minimal]) },
  { path: '/collection-profiles/assignments', body: page([assigned('global', null)]) },
  { path: '/agents/a1/config', body: { config: { modules: minimal.modules }, source_scope: { 'agent.metrics': 'profile' }, profile: { id: 'minimal', version: 1, scope_type: 'global' } } },
  { method: 'PUT', path: '/module-configs', body: saved({}) },
];
const interval = () => screen.findByLabelText(/^Interval/);

beforeEach(() => resetUrlStatePending());
afterEach(() => vi.unstubAllGlobals());

describe('Module settings above a collection profile', () => {
  it('starts from the values in effect and stores only what was changed', async () => {
    const { calls } = mockServer(routes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.metrics' });
    expect(await interval()).toHaveValue('300');
    expect(screen.getAllByText('From the profile Minimal').length).toBeGreaterThan(0);
    expect(screen.getByText(/collection profile Minimal, turned on/)).toBeInTheDocument();
    expect(screen.getByText(/Saving stores only the fields you change here/)).toHaveTextContent('stays turned on for all agents');
    await userEvent.clear(screen.getByLabelText(/^Top/));
    await userEvent.type(screen.getByLabelText(/^Top/), '5');
    await userEvent.click(screen.getByRole('button', { name: 'Customise for all agents' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ scope_type: 'global', scope_id: null, module_id: 'agent.metrics', enabled: true, settings: { top: 5 } }));
  });

  it('keeps what was stored before', async () => {
    const { calls } = mockServer(routes([saved({ interval_secs: 30 })]), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.metrics' });
    expect(await interval()).toHaveValue('30');
    await userEvent.clear(screen.getByLabelText(/^Top/));
    await userEvent.type(screen.getByLabelText(/^Top/), '5');
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toHaveProperty('settings', { interval_secs: 30, top: 5 }));
  });

  it('names the profile for one agent', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.metrics&scope_type=agent&scope_id=a1' });
    expect(await interval()).toHaveValue('300');
    expect(screen.getByText(/This agent currently uses the settings of/)).toHaveTextContent('profile Minimal');
  });

  it.each([
    ['the saved settings', '/module-configs'],
    ['the profiles', '/collection-profiles/assignments'],
  ])('offers no form while %s could not be read', async (_, path) => {
    mockServer([{ path, status: 422, body: apiError('validation_failed', 'boom') }, ...routes()], { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.metrics' });
    const detail = (await screen.findByText('Configuration')).closest('.mod-detail') as HTMLElement;
    expect(await within(detail).findByText('boom')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Customise for/ })).not.toBeInTheDocument();
  });
});

describe('The layers', () => {
  const at = (scope: 'global' | 'system' | 'agent', id: string | null, a: AppliedProfiles, configs: ModuleConfig[] = [], mod = 'linux.process') => ({
    on: effectiveEnabled(mod, scope, id, configs, [AGENT], true, a),
    level: levelState(mod, scope, id, configs, [AGENT], [SYS], a).kind,
  });

  it('puts a profile below every saved setting and above the defaults', () => {
    expect(at('global', null, applied(assigned('global', null)))).toEqual({ on: { enabled: false, onElsewhere: 0 }, level: 'profile' });
    expect(at('agent', 'a1', applied(assigned('system', 's1')))).toEqual({ on: { enabled: false, onElsewhere: 0 }, level: 'profile' });
    expect(at('global', null, applied(assigned('system', 's1')))).toEqual({ on: { enabled: true, onElsewhere: 0 }, level: 'default' });
    const own = { ...saved({}), module_id: 'linux.process' };
    expect(at('agent', 'a1', applied(assigned('agent', 'a1')), [own])).toEqual({ on: { enabled: true, onElsewhere: 0 }, level: 'inherited' });
  });

  it('names the profile where an agent policy inherits from it, and where events are missing', () => {
    expect(inheritedPolicyValue('buffer_max_mb', 'top', 'agent', 'a1', [], [AGENT], [SYS], applied(assigned('global', null)))).toEqual({ value: 1024, from: 'profile Minimal' });
    const proc = { manifest: { id: 'linux.process', name: 'Processes', enabled_by_default: true } } as unknown as ModuleCatalogEntry;
    expect(collectorVerdict('processes', [proc], []).kind).toBe('on');
    expect(collectorVerdict('processes', [proc], [], applied(assigned('global', null))).kind).toBe('off');
  });

  it('carries over only differences', () => {
    expect(withChanges({ x: { a: 1 }, keep: 1 }, { x: { a: 1, b: 2 }, y: 1, z: [1] }, { x: { a: 1, b: 3 }, z: [1] })).toEqual({ x: { a: 1, b: 3 }, keep: 1 });
  });
});
