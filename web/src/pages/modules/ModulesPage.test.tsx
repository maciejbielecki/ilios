import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, ModuleCatalogEntry, ModuleConfig, ServerModule, SystemRecord } from '../../api/types';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import modulesJson from '../../test/fixtures/modules/modules.json';
import ModulesPage from './ModulesPage';
import { groupFindings, switchLabel } from './ModuleConfigEditor';
import { inheritedPolicyValue } from './PolicyTab';
import { toggleBlockReason } from './ServerModulesTab';
import { reportFindings, catalogHealth, countedHealth, entryForAgents } from './health';
import { effectiveEnabled, levelState, levelText } from './levels';
import { capabilityName, explainReason, firstSentence, capabilityImpact, wantsElevation, ELEVATION_HINT } from './reasons';

const modules = modulesJson as unknown as ServerModule[];
const byId = (id: string) => modules.find((m) => m.id === id)!;

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [...extra, { path: '/modules', body: modules }, { path: '/modules/signers', body: [] }];
}

const sw = (name: string) => screen.getByRole('switch', { name: `Enable ${name}` });

describe('Modules — server modules & plugins', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('explains why a module cannot be toggled', () => {
    expect(toggleBlockReason(byId('core.server'))).toMatch(/cannot be disabled/);
    expect(toggleBlockReason(byId('core.incidents'))).toMatch(/always on/);
    // detect.* modules can be switched: the server flag says so
    expect(toggleBlockReason(byId('detect.rules'))).toBeNull();
    expect(toggleBlockReason(byId('notify.webhook'))).toBeNull();
    const plugin: ServerModule = { ...byId('notify.webhook'), id: 'example.plugin', source: 'plugin', enabled: false, signature_status: 'unsigned', toggle_supported: true };
    expect(toggleBlockReason(plugin)).toMatch(/signature is verified/);
    expect(toggleBlockReason({ ...plugin, signature_status: 'verified' })).toBeNull();
  });

  it('disables only the switches the server refuses', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText('core.server');
    expect(sw(byId('core.server').name)).toBeDisabled();
    expect(sw(byId('core.incidents').name)).toBeDisabled();
    expect(sw(byId('detect.rules').name)).toBeEnabled();
    expect(sw(byId('notify.webhook').name)).toBeEnabled();
  });

  it('shows a 409 refusal from the server with its code and message', async () => {
    const wh = byId('notify.webhook');
    const { calls } = mockServer(
      routes([
        {
          method: 'PATCH',
          path: `/modules/${wh.id}`,
          status: 409,
          body: apiError('toggle_not_supported', 'this pipeline module is always on'),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText(wh.id);
    await userEvent.click(sw(wh.name));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('toggle_not_supported');
    expect(alert).toHaveTextContent('this pipeline module is always on');
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ enabled: false });
  });

  it('shows the server reason when a plugin upload is rejected', async () => {
    const { calls } = mockServer(
      routes([
        {
          method: 'POST',
          path: '/modules/install',
          status: 422,
          body: apiError('validation_failed', 'invalid input', { fields: { file: 'not a plugin package (missing manifest)' } }),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    const input = await screen.findByLabelText('Plugin package');
    fireEvent.change(input, { target: { files: [new File(['garbage'], 'bad.ilpkg')] } });
    await userEvent.click(screen.getByRole('button', { name: /Upload/ }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Upload rejected');
    expect(alert).toHaveTextContent('missing manifest');
    const post = calls.find((c) => c.method === 'POST' && c.path === '/modules/install');
    expect(post?.body).toBeInstanceOf(FormData);
    expect((post?.body as FormData).get('file')).toBeInstanceOf(File);
  });

  it('viewers get no install panel and no usable switches', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText('notify.webhook');
    expect(screen.queryByLabelText('Plugin package')).not.toBeInTheDocument();
    expect(sw(byId('notify.webhook').name)).toBeDisabled();
  });
});

// ---------------------------------------------------------------------------
// Plain wording, policy tab, catalog health
// ---------------------------------------------------------------------------

const SYS = { id: 'sys-1', name: 'Web shop' } as SystemRecord;
const AGENT = { id: 'ag-1', system_id: 'sys-1', name: 'web-01', hostname: 'web-01', os_family: 'linux' } as Agent;
const cfg = (module_id: string, scope_type: ModuleConfig['scope_type'], scope_id: string | null): ModuleConfig => ({
  id: `${module_id}-${scope_type}-${scope_id}`, scope_type, scope_id, module_id, enabled: true, settings: {}, updated_at: '2026-12-18T10:00:00Z',
});
const entry = (id: string, summary: ModuleCatalogEntry['capability_summary'], agents = 2): ModuleCatalogEntry => ({
  manifest: {
    id, name: `Module ${id}`, version: '0.1.0', description: '', kind: 'agent', platforms: [], dependencies: [],
    config_schema: { type: 'object', properties: { debounce_ms: { type: 'integer', default: 200 } } }, default_settings: {},
    enabled_by_default: true, capabilities: [], permissions: [], docs: '',
  },
  agents_reporting: agents,
  capability_summary: summary,
});

describe('catalogHealth', () => {
  it('reads naturally and derives only what the counts allow', () => {
    expect(catalogHealth(entry('a', { linux: { x: { supported: 2 }, y: { supported: 2 } } }))).toMatchObject({ tone: 'good', text: 'Works on 2 of 2 agents' });
    expect(catalogHealth(entry('a', { linux: { x: { supported: 1 } } }))).toMatchObject({ text: 'Works on 1 of 1 agent' });
    // limits by design (reduced method) are not warnings, and x6 style counts must not leak out
    expect(catalogHealth(entry('a', { windows: { x: { supported: 2 }, y: { limited: 2 }, z: { supported: 2 } } }))).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
    expect(catalogHealth(entry('a', { windows: { x: { supported: 1, limited: 1 } } }))).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
    // the counts carry no reason ("Windows has no load average" is unavailable too): never orange, point to the agent
    expect(catalogHealth(entry('a', { linux: { x: { supported: 1, unavailable: 1 }, y: { supported: 2 } } }))).toMatchObject({ tone: 'muted', text: 'Some capabilities unavailable on 1 agent', detail: 'Works on 1 of 2 agents · Details are available per system or agent' });
    // not implemented is a documented gap, not a problem
    expect(catalogHealth(entry('a', { linux: { x: { supported: 2 }, y: { not_implemented: 2 } } }))).toMatchObject({ tone: 'good', text: 'Works on 2 of 2 agents' });
    expect(catalogHealth(entry('a', { linux: { x: { unavailable: 2 }, y: { not_implemented: 2 } } }))).toMatchObject({ tone: 'muted', text: 'Not available on this OS' });
    expect(catalogHealth(entry('a', { windows: { x: { supported: 1 } }, linux: { x: { unavailable: 1 } } }))).toMatchObject({ tone: 'good', text: 'Works on 1 of 2 agents', detail: 'Not available on Linux' });
    expect(catalogHealth(entry('a', undefined))).toMatchObject({ tone: 'muted', text: 'No reports yet' });
  });

  it('can be narrowed to one OS', () => {
    const e = entry('a', { windows: { x: { supported: 1 } }, linux: { x: { limited: 3 } } });
    expect(catalogHealth(e, 'windows').text).toBe('Works on 1 of 1 agent');
    expect(catalogHealth(e, 'linux').text).toBe('Works, with limits');
  });
});

describe('catalogHealth from the server\'s verdict counts (health_summary)', () => {
  const counts = (c: Partial<import('../../api/types').ModuleHealthCounts>) => ({ agents: 0, off: 0, working: 0, limited: 0, needs_attention: 0, not_available: 0, ...c });
  // capability counts that alone would read "Some capabilities unavailable on 30 agents"
  const withCounts = (health: ModuleCatalogEntry['health_summary']): ModuleCatalogEntry => ({ ...entry('a', { windows: { x: { supported: 40, unavailable: 30 } } }, 70), health_summary: health });

  it('orange with the number of agents when a main source is unavailable; limits and the rest are muted or good', () => {
    expect(catalogHealth(withCounts({ windows: counts({ agents: 70, working: 40, limited: 27, needs_attention: 3 }) }))).toEqual({
      tone: 'warn', text: 'Needs attention on 3 agents', detail: 'Works with limits on 27 agents · Select a system or an agent for the reason',
    });
    expect(countedHealth(counts({ agents: 2, working: 1, needs_attention: 1 }))).toEqual({ tone: 'warn', text: 'Needs attention on 1 agent', detail: 'Select a system or an agent for the reason' });
    expect(catalogHealth(withCounts({ windows: counts({ agents: 70, working: 40, limited: 30 }) }))).toEqual({
      tone: 'muted', text: 'Works, with limits', detail: 'Works with limits on 30 agents · Select a system or an agent for the reason',
    });
    expect(catalogHealth(withCounts({ windows: counts({ agents: 70, working: 70 }) }))).toEqual({ tone: 'good', text: 'Works on 70 of 70 agents' });
    // switched-off agents are not counted as failing or as the base of "Works on"
    expect(countedHealth(counts({ agents: 30, off: 4, working: 26 }))).toEqual({ tone: 'good', text: 'Works on 26 of 26 agents' });
    expect(countedHealth(counts({ agents: 30, off: 30 }))).toMatchObject({ tone: 'muted', text: 'Turned off' });
    expect(countedHealth(counts({ agents: 30, not_available: 30 }))).toEqual({ tone: 'muted', text: 'Not available on this OS' });
    expect(countedHealth(counts({ agents: 30, working: 20, not_available: 10 }))).toEqual({
      tone: 'muted', text: 'Works, with limits', detail: 'Not available on 10 agents · Select a system or an agent for the reason',
    });
    expect(countedHealth(counts({}))).toEqual({ tone: 'muted', text: 'No reports yet' });
  });

  it('adds the operating systems up, or looks at the chosen one', () => {
    const e = withCounts({ windows: counts({ agents: 30, working: 29, needs_attention: 1 }), linux: counts({ agents: 40, working: 30, limited: 10 }) });
    expect(catalogHealth(e)).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent', detail: 'Works with limits on 10 agents · Select a system or an agent for the reason' });
    expect(catalogHealth(e, 'linux')).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
    expect(catalogHealth(e, 'windows')).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent' });
  });

  it('yields to what is known better: the level\'s own switch and the reports of the agents in view', () => {
    const e = withCounts({ windows: counts({ agents: 70, working: 67, needs_attention: 3 }) });
    expect(catalogHealth(e, '', { enabled: false })).toMatchObject({ tone: 'muted', text: 'Turned off' });
    const fine = { manifest: { id: 'a' }, enabled: true, capabilities: [{ id: 'c', status: 'supported', mechanism: '', detail: '', requires_privilege: false }], health: { state: 'healthy', detail: '', errors: 0 } } as unknown as import('../../api/types').ModuleReport;
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [fine] } })).toEqual({ tone: 'good', text: 'Works on 1 of 1 agent' });
    // the entry narrowed to chosen agents no longer carries the counts of all agents
    expect(entryForAgents(e, 'a', []).health_summary).toBeUndefined();
  });
});

describe('catalogHealth — what is turned off, limited by design, or really wrong', () => {
  const cap = (status: string, extra: Record<string, unknown> = {}) => ({ id: 'c', status, mechanism: '', detail: '', requires_privilege: false, ...extra });
  const report = (caps: unknown[], extra: Record<string, unknown> = {}) =>
    ({ manifest: { id: 'a' }, enabled: true, capabilities: caps, health: { state: 'healthy', detail: '', errors: 0 }, ...extra }) as unknown as import('../../api/types').ModuleReport;
  const e = entry('a', { linux: { x: { supported: 2 } } });

  it('a turned-off module is neutral "Turned off", not limited', () => {
    expect(catalogHealth(entry('a', { linux: { x: { limited: 2 } } }), '', { enabled: false })).toMatchObject({ tone: 'muted', text: 'Turned off' });
  });

  it('scoped: a limit by design reads neutral with the capability’s own reason', () => {
    const r = report([cap('supported'), cap('limited', { mechanism: 'polling', detail: 'Polling every 2 s instead of kernel events. Install auditd for real-time data.' })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [r] } })).toEqual({ tone: 'muted', text: 'Works, with limits', detail: 'Polling every 2 s instead of kernel events.' });
  });

  it('scoped: an unavailable capability or a degraded module is a warning with the reason; a privilege-limited one is only a limit', () => {
    const priv = report([cap('supported'), cap('limited', { requires_privilege: true, detail: 'unreadable: /etc/shadow' })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [priv] } })).toEqual({ tone: 'muted', text: 'Works, with limits', detail: `C: unreadable: /etc/shadow · ${ELEVATION_HINT}` });
    const denied = report([cap('supported'), cap('unavailable', { requires_privilege: true, detail: 'Access is denied. (os error 5)' })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [denied] } })).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent', detail: 'Access is denied.' });
    const un = report([cap('supported'), cap('unavailable', { detail: 'auditd is not running' })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [un] } })).toMatchObject({ tone: 'warn', detail: 'C: auditd is not running.' });
    const deg = report([cap('supported')], { health: { state: 'degraded', detail: 'Watcher error', errors: 1 } });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [deg] } })).toMatchObject({ tone: 'warn', detail: 'Watcher error.' });
  });

  it('scoped: only the chosen agents count; off, nothing working and not reported are muted', () => {
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [report([cap('supported')]), report([cap('supported')])] } })).toMatchObject({ tone: 'good', text: 'Works on 2 of 2 agents' });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [report([cap('supported')], { enabled: false })] } })).toMatchObject({ tone: 'muted', text: 'Turned off' });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [report([cap('not_implemented', { detail: 'Not built yet.' })])] } })).toMatchObject({ tone: 'muted', text: 'Not available on this OS' });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [] } })).toMatchObject({ tone: 'muted', text: 'Not reported by these agents' });
    expect(catalogHealth(e, '', { scoped: { agents: 0, reports: [] } })).toMatchObject({ tone: 'muted', text: 'No agents here' });
  });
});

describe('one rule for the health line, in both scopes', () => {
  const cap = (id: string, status: string, detail = '', extra: Record<string, unknown> = {}) => ({ id, status, mechanism: '', detail, requires_privilege: false, ...extra });
  const rep = (caps: unknown[], health: Record<string, unknown> = { state: 'healthy', detail: '', errors: 0 }) =>
    ({ manifest: { id: 'a' }, enabled: true, capabilities: caps, health }) as unknown as import('../../api/types').ModuleReport;
  const e = entry('a', { windows: { x: { supported: 1 } } }, 1);
  const POLL = 'polling every 2000 ms (with or without elevation): connections shorter than the interval are missed; to record every connection use Security 5156 via windows.eventlog (needs the Filtering Platform Connection audit policy and an Administrator/LocalSystem agent) or Sysmon event 3; kernel ETW tracing is not implemented in this version';

  it.each([
    // by design / no statement about this host
    ['Windows has no load average (Host metrics)', cap('metrics.load', 'unavailable', 'Windows has no load average'), 'limit', false],
    ['polling fallback with Administrator in its note (Network, Processes)', cap('network.connections', 'limited', POLL, { mechanism: 'polling' }), 'limit', false],
    ['not implemented, privileged', cap('etw.process', 'not_implemented', 'real-time ETW consumer is not implemented in this version', { requires_privilege: true }), 'none', false],
    ['supported', cap('x', 'supported'), 'none', false],
    ['switched off on purpose', cap('file.realtime', 'unavailable', 'disabled by settings (realtime = false); rescans only'), 'limit', false],
    ['disabled by configuration', cap('kernel.log', 'unavailable', 'disabled by configuration'), 'limit', false],
    ['nothing configured', cap('log.file_tail', 'unavailable', 'no log sources configured'), 'limit', false],
    ['optional policy', cap('powershell.transcription', 'unavailable', "policy 'Turn on PowerShell Transcription' not enabled (optional; transcripts are files)"), 'limit', false],
    ['optional Sysmon absent', cap('eventlog.channel:Sysmon', 'unavailable', 'Sysmon is not installed (channel not found)'), 'limit', false],
    ['protected processes stay unreadable even when elevated', cap('process.cmdline', 'limited', '3 of 9 command lines readable now (protected processes stay unreadable)'), 'limit', false],
    // partial coverage is a limit, with the elevation hint when privileges would lift it
    ['privilege flag on a limit', cap('x', 'limited', 'reduced', { requires_privilege: true }), 'limit', true],
    ['processes: N of M command lines need elevation', cap('process.cmdline', 'limited', '171 of 327 command lines and 180 of 327 process handles readable now; other users\' and protected processes need elevation', { requires_privilege: true, mechanism: 'NtQueryInformationProcess' }), 'limit', true],
    ['network: image path readable for N of M (no flag)', cap('network.process_attribution', 'limited', 'pid and process name always; image path readable for 21 of 45 owning processes (others need elevation)', { mechanism: 'iphelper' }), 'limit', true],
    ['file integrity: unreadable without elevated privileges', cap('file.integrity', 'limited', 'unreadable without elevated privileges: C:\\Windows\\System32\\config', { requires_privilege: true }), 'limit', true],
    ['file integrity: unreadable paths, text only', cap('file.integrity', 'limited', 'unreadable without elevated privileges: /etc/shadow'), 'limit', true],
    ['script block logging policy off is still only limited', cap('powershell.script_block_logging', 'limited', 'policy not enabled: only script blocks PowerShell itself flags as suspicious are logged', { mechanism: 'auto-logging' }), 'limit', false],
    // cannot do its job for a fixable reason
    ['access denied to a whole source (flag)', cap('registry.changes', 'unavailable', 'Access is denied. (os error 5)', { requires_privilege: true }), 'problem', false],
    ['access denied to a whole source (text)', cap('registry.changes', 'unavailable', 'Access is denied. (os error 5)'), 'problem', false],
    ['event log channel ACL', cap('eventlog.channel:Security', 'unavailable', 'ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it', { requires_privilege: true }), 'problem', false],
    ['disabled log channel', cap('eventlog.security', 'unavailable', 'channel is disabled; enable it from an elevated shell: wevtutil sl "Security" /e:true'), 'problem', false],
    ['policy not enabled', cap('powershell.module_logging', 'unavailable', 'policy not enabled (no 4103 events)'), 'problem', false],
    ['service not running', cap('audit.exec', 'unavailable', 'auditd is not running'), 'problem', false],
  ])('capabilityImpact: %s → %s (elevation hint: %s)', (_n, c, want, hint) => {
    expect(capabilityImpact(c as never)).toBe(want);
    if (want === 'limit') expect(wantsElevation(c as never)).toBe(hint);
  });

  // The measured case: the same two agents, one unprivileged on purpose, one fine. Each module's real reports.
  const SECURITY_DENIED = 'ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it; run as LocalSystem or add the account to \'Event Log Readers\'';
  const WIN_E2E: Record<string, unknown[]> = {
    'agent.network': [
      cap('network.connections', 'limited', POLL, { mechanism: 'polling' }),
      cap('network.listeners', 'supported'),
      cap('network.process_attribution', 'limited', 'pid and process name always; image path readable for 21 of 45 owning processes (others need elevation)', { mechanism: 'iphelper' }),
    ],
    'agent.process': [
      cap('process.creation', 'limited', POLL, { mechanism: 'polling' }),
      cap('process.cmdline', 'limited', '171 of 327 command lines and 180 of 327 process handles readable now; other users\' and protected processes need elevation', { requires_privilege: true }),
    ],
    'agent.fim': [
      cap('file.integrity', 'limited', 'unreadable without elevated privileges: C:\\Windows\\System32\\config\\SAM', { requires_privilege: true }),
      cap('file.realtime', 'supported'),
    ],
    'agent.eventlog': [cap('eventlog.channel:Application', 'supported'), cap('eventlog.channel:Security', 'unavailable', SECURITY_DENIED, { requires_privilege: true })],
    // one denied directory of two: the module still watches the other, as its own `file.changes` summary says
    'agent.filesystem': [
      cap('file.watch:C:\\Data', 'supported'),
      cap('file.watch:C:\\Secure', 'unavailable', 'Access is denied. (os error 5) — run the agent elevated', { requires_privilege: true }),
      cap('file.changes', 'limited', '1 of 2 configured directories can be watched', { mechanism: 'ReadDirectoryChangesW' }),
    ],
    'agent.powershell': [cap('powershell.script_block_logging', 'limited', 'policy not enabled: only script blocks PowerShell itself flags as suspicious are logged', { mechanism: 'auto-logging' }), cap('powershell.module_logging', 'unavailable', 'policy not enabled (no 4103 events); enable Module Logging')],
    'agent.metrics': [cap('metrics.cpu', 'supported'), cap('metrics.load', 'unavailable', 'Windows has no load average')],
  };
  // orange: the module's main source is completely unavailable (the Security log; the module-logging policy)
  const ORANGE_ON_ONE = new Set(['agent.eventlog', 'agent.powershell']);
  const reportsFor = (id: string) => rep(WIN_E2E[id] as never[]);
  const HEALTHY = (id: string) => rep((WIN_E2E[id] as { id: string }[]).map((c) => cap(c.id, 'supported')));

  it.each(Object.keys(WIN_E2E))('%s: one verdict for the same two hosts in every scope', (id) => {
    const entryFor = entry(id, { windows: { x: { supported: 2 } } }, 2);
    const hosts = [reportsFor(id), HEALTHY(id)];
    const all = catalogHealth(entryFor, '', { scoped: { agents: 2, reports: hosts } });
    const system = catalogHealth(entryFor, '', { scoped: { agents: 2, reports: [...hosts] } });
    expect(all).toEqual(system);
    const one = catalogHealth(entryFor, '', { scoped: { agents: 1, reports: [reportsFor(id)] } });
    expect(one.tone).toBe(all.tone);
    if (ORANGE_ON_ONE.has(id)) {
      expect(all).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent' });
      expect(one).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent' });
    } else if (id === 'agent.metrics') {
      expect(all).toMatchObject({ tone: 'muted', text: 'Works, with limits', detail: 'Windows has no load average.' });
    } else {
      expect(all).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
      expect(one).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
      expect(`${one.detail}`).toContain(ELEVATION_HINT);
    }
  });

  it('partial coverage says why and what to do', () => {
    const net = catalogHealth(entry('agent.network', {}), '', { scoped: { agents: 1, reports: [reportsFor('agent.network')] } });
    expect(net).toEqual({ tone: 'muted', text: 'Works, with limits', detail: `Network process attribution: pid and process name always; image path readable for 21 of 45 owning processes (others need elevation) · ${ELEVATION_HINT}` });
    const procs = catalogHealth(entry('agent.process', {}), '', { scoped: { agents: 1, reports: [reportsFor('agent.process')] } });
    expect(procs.detail).toMatch(/^171 of 327 command lines and 180 of 327 process handles readable now; other users' and protected processes need elevation · Run the agent elevated/);
  });

  it('Host metrics with only "Windows has no load average" is muted in both scopes', () => {
    const metrics = entry('host.metrics', { windows: { 'metrics.load': { unavailable: 2 }, 'metrics.cpu': { supported: 2 } } });
    expect(catalogHealth(metrics)).toMatchObject({ tone: 'muted', text: 'Some capabilities unavailable on 2 agents' });
    expect(catalogHealth(metrics).detail).toContain('Details are available per system or agent');
    const scoped = catalogHealth(metrics, '', { scoped: { agents: 1, reports: [rep([cap('metrics.cpu', 'supported'), cap('metrics.load', 'unavailable', 'Windows has no load average')])] } });
    expect(scoped).toEqual({ tone: 'muted', text: 'Works, with limits', detail: 'Windows has no load average.' });
  });

  it('one agent: Network and Processes with "polling every 2000 ms" are muted, not "Needs attention"', () => {
    const r = rep([cap('network.listeners', 'supported'), cap('network.connections', 'limited', POLL, { mechanism: 'polling' })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [r] } })).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
  });

  it('one agent: a degraded File integrity module is orange even when its capabilities are fine', () => {
    const r = rep([cap('file.integrity', 'supported')], { state: 'degraded', detail: 'watcher lost events', errors: 0 });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [r] } })).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent', detail: 'Watcher lost events.' });
  });

  it('errors alone do not make it orange; a fixable limit does', () => {
    const quiet = rep([cap('c', 'supported')], { state: 'healthy', detail: '', errors: 4 });
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [quiet] } })).toMatchObject({ tone: 'good' });
    const priv = rep([cap('c', 'unavailable', 'channel is disabled; enable it')]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [priv] } })).toMatchObject({ tone: 'warn' });
    const partial = rep([cap('c', 'limited', 'unreadable: /etc/shadow', { requires_privilege: true })]);
    expect(catalogHealth(e, '', { scoped: { agents: 1, reports: [partial] } })).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
  });

  it('counts only the chosen agents and says so', () => {
    const catalogEntry = entry('a', { windows: { x: { supported: 2 } } }, 2);
    const a1 = { id: 'a1', os_family: 'windows', modules: [rep([cap('x', 'unavailable', 'Windows has no load average')])] } as unknown as Agent;
    const a2 = { id: 'a2', os_family: 'windows', modules: [] } as unknown as Agent;
    const one = entryForAgents(catalogEntry, 'a', [a1, a2]);
    expect(one.agents_reporting).toBe(1);
    expect(one.capability_summary).toEqual({ windows: { x: { unavailable: 1 } } });
  });

  it('names the switch state and audience', () => {
    expect(switchLabel(true, 'web-01')).toBe('Turned on for web-01');
    expect(switchLabel(false, 'all agents')).toBe('Turned off for all agents');
  });
});

describe('effectiveEnabled and level wording', () => {
  it('takes the narrowest saved setting, else the manifest default', () => {
    const off = { ...cfg('m', 'global', null), enabled: false };
    expect(effectiveEnabled('m', 'global', null, [], [AGENT], false).enabled).toBe(false);
    expect(effectiveEnabled('m', 'global', null, [off], [AGENT], true).enabled).toBe(false);
    expect(effectiveEnabled('m', 'agent', 'ag-1', [off, cfg('m', 'system', 'sys-1')], [AGENT], false).enabled).toBe(true);
    expect(effectiveEnabled('m', 'global', null, [off, cfg('m', 'agent', 'ag-1')], [AGENT], true)).toEqual({ enabled: false, onElsewhere: 1 });
  });

  it('words the level for all agents and explains each value', () => {
    expect(levelText({ kind: 'default', label: 'Default' }, 'global', false)).toMatchObject({ label: 'Default', title: expect.stringContaining('turned off by default') });
    expect(levelText({ kind: 'custom', label: 'Customised here' }, 'global').label).toBe('Customised for all agents');
    expect(levelText({ kind: 'custom', label: 'Customised here' }, 'agent').label).toBe('Customised here');
    expect(levelText({ kind: 'inherited', label: 'Inherited from all agents' }, 'agent').title).toMatch(/broader level/);
  });
});

describe('inheritedPolicyValue', () => {
  const pol = (scope_type: 'global' | 'system', scope_id: string | null, policy: Record<string, unknown>) =>
    ({ id: `${scope_type}`, scope_type, scope_id, policy, updated_at: '2026-12-18T10:00:00Z' }) as unknown as import('../../api/types').AgentPolicy;
  it('shows the nearest broader value, else the built-in default', () => {
    const ps = [pol('global', null, { privacy: { collect_cmdline: false } }), pol('system', 'sys-1', { privacy: { collect_usernames: false }, batch_max_events: 50 })];
    expect(inheritedPolicyValue('collect_cmdline', 'privacy', 'agent', 'ag-1', ps, [AGENT], [SYS])).toEqual({ value: false, from: 'all agents' });
    expect(inheritedPolicyValue('collect_usernames', 'privacy', 'agent', 'ag-1', ps, [AGENT], [SYS])).toEqual({ value: false, from: 'Web shop' });
    expect(inheritedPolicyValue('collect_raw', 'privacy', 'system', 'sys-1', ps, [AGENT], [SYS])).toEqual({ value: false, from: 'the built-in default' });
    expect(inheritedPolicyValue('batch_max_events', 'top', 'agent', 'ag-1', ps, [AGENT], [SYS])).toEqual({ value: 50, from: 'Web shop' });
    expect(inheritedPolicyValue('collect_cmdline', 'privacy', 'global', null, ps, [AGENT], [SYS])).toEqual({ value: true, from: 'the built-in default' });
  });
});

describe('levelState', () => {
  it('tells default, inherited and customised apart', () => {
    const configs = [cfg('m', 'global', null), cfg('s', 'system', 'sys-1'), cfg('here', 'agent', 'ag-1')];
    expect(levelState('none', 'global', null, configs, [AGENT], [SYS])).toEqual({ kind: 'default', label: 'Default' });
    expect(levelState('m', 'global', null, configs, [AGENT], [SYS])).toEqual({ kind: 'custom', label: 'Customised here' });
    expect(levelState('m', 'system', 'sys-1', configs, [AGENT], [SYS])).toEqual({ kind: 'inherited', label: 'Inherited from all agents' });
    expect(levelState('s', 'agent', 'ag-1', configs, [AGENT], [SYS])).toEqual({ kind: 'inherited', label: 'Inherited from Web shop' });
    expect(levelState('m', 'agent', 'ag-1', configs, [AGENT], [SYS])).toEqual({ kind: 'inherited', label: 'Inherited from all agents' });
    expect(levelState('here', 'agent', 'ag-1', configs, [AGENT], [SYS])).toEqual({ kind: 'custom', label: 'Customised here' });
  });
});

describe('Modules — agent modules wording', () => {
  afterEach(() => vi.unstubAllGlobals());

  const catalog = {
    items: [entry('fim.watch', { linux: { a: { supported: 2 }, b: { limited: 2 } } }), entry('net.dns', { windows: { a: { supported: 2 } } })],
    total: 2, limit: 2, offset: 0,
  };
  const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
  const agentRoutes = (configs: ModuleConfig[] = []): MockRoute[] => [
    { path: '/module-catalog', body: catalog },
    { path: '/systems', body: page([SYS]) },
    { path: '/agents', body: page([AGENT]) },
    { path: '/module-configs', body: page(configs) },
    { path: '/agent-policies', body: page([]) },
  ];

  it('speaks of who a setting applies to, not of scopes and overrides', async () => {
    mockServer(agentRoutes([cfg('net.dns', 'global', null)]), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=fim.watch' });
    expect(await screen.findByRole('columnheader', { name: 'At this level' })).toBeInTheDocument();
    const scope = screen.getByRole('combobox', { name: 'Applies to' });
    expect(Array.from((scope as HTMLSelectElement).options).map((o) => o.text)).toEqual(['All agents', 'One system', 'One agent']);
    expect(screen.getByText(/win over those of its system, which win over the settings for all agents/)).toBeInTheDocument();
    expect(screen.queryByText(/Scope: global/)).not.toBeInTheDocument();
    expect(screen.queryByText(/manifest defaults/i)).not.toBeInTheDocument();
    expect(await screen.findByText('Built-in defaults are in use everywhere (turned on by default).')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Customise for all agents' })).toBeInTheDocument();
    // health summary instead of "Supported ×6"; the raw counts stay in the detail panel
    expect(screen.getByText('Works, with limits')).toBeInTheDocument();
    expect(screen.getByText('Works on 2 of 2 agents')).toBeInTheDocument();
    expect(screen.queryByText(/×\d/)).not.toBeInTheDocument();
    // wide-only columns fold away
    expect(screen.getByRole('columnheader', { name: 'Version' })).toHaveClass('hide-xl');
    expect(screen.getByRole('columnheader', { name: 'Kind' })).toHaveClass('hide-xl');
  });

  it('offers "Use inherited settings" for a customised module', async () => {
    mockServer(agentRoutes([cfg('fim.watch', 'global', null)]), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=fim.watch' });
    expect(await screen.findByRole('button', { name: 'Use inherited settings' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeInTheDocument();
    expect(screen.getAllByText('Customised for all agents').length).toBeGreaterThan(0);
  });

  it('puts privacy in its own tab with transport tuning under Advanced', async () => {
    const { calls } = mockServer(agentRoutes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?tab=policy' });
    expect(await screen.findByRole('tab', { name: 'Privacy & agent policy' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Applies to' })).toBeInTheDocument();
    expect(await screen.findByLabelText('Collect command lines')).toBeInTheDocument();
    expect(screen.getByLabelText('Collect user names')).toBeInTheDocument();
    expect(screen.queryByLabelText(/Heartbeat interval/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Advanced' }));
    await userEvent.type(screen.getByLabelText(/Heartbeat interval/), '30');
    await userEvent.selectOptions(screen.getByLabelText('Collect command lines'), 'false');
    await userEvent.click(screen.getByRole('button', { name: /Save privacy/ }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT' && c.path === '/agent-policies')).toBe(true));
  });

  it('shows what "Inherit" resolves to in the privacy editor', async () => {
    mockServer(agentRoutes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: `/modules?tab=policy&scope_type=agent&scope_id=${AGENT.id}` });
    const sel = (await screen.findByLabelText('Collect command lines')) as HTMLSelectElement;
    await waitFor(() => expect(Array.from(sel.options).map((o) => o.text)).toContain('Inherit (currently: Yes, built-in default)'));
  });

  it('keeps the privacy editor out of the agent modules tab', async () => {
    mockServer(agentRoutes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules' });
    await screen.findByText('Module fim.watch');
    expect(screen.queryByLabelText('Collect command lines')).not.toBeInTheDocument();
  });
});

describe('Modules — the same verdict in "All agents", one system and one agent', () => {
  afterEach(() => vi.unstubAllGlobals());

  const cap = (id: string, status: string, detail = '', extra: Record<string, unknown> = {}) => ({ id, status, mechanism: '', detail, requires_privilege: false, ...extra });
  const report = (id: string, caps: unknown[]) => ({ manifest: { id }, enabled: true, capabilities: caps, health: { state: 'healthy', detail: '', errors: 0 } });
  const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
  const netLimit = cap('network.process_attribution', 'limited', 'pid and process name always; image path readable for 21 of 45 owning processes (others need elevation)', { mechanism: 'iphelper' });
  const psDown = cap('powershell.module_logging', 'unavailable', 'policy not enabled (no 4103 events)');
  const mk = (id: string) => ({ id, system_id: 'sys-e2e', name: id, hostname: id, os_family: 'windows' });
  const win = { ...mk('win-e2e'), modules: [report('agent.network', [cap('network.listeners', 'supported'), netLimit]), report('agent.powershell', [psDown])] };
  const other = { ...mk('win-ok'), modules: [report('agent.network', [cap('network.listeners', 'supported'), cap('network.process_attribution', 'supported')]), report('agent.powershell', [cap('powershell.module_logging', 'supported')])] };
  const catalog = page(['agent.network', 'agent.powershell'].map((id) => entry(id, { windows: { x: { supported: 2 } } })));
  const fleet = (agents: unknown[]): MockRoute[] => [
    { path: '/module-catalog', body: catalog },
    { path: '/systems', body: page([{ id: 'sys-e2e', name: 'e2e' }]) },
    { path: '/agents', body: page(agents) },
    { path: /^\/agents\/[^/]+$/, body: (req: { path: string }) => [win, other].find((a) => `/agents/${a.id}` === req.path) },
    { path: '/module-configs', body: page([]) },
    { path: '/agent-policies', body: page([]) },
  ];
  const rowText = (name: string) => (screen.getAllByText(`Module ${name}`).map((n) => n.closest('tr')).find(Boolean)?.textContent ?? '');
  const healthOf = (name: string) => rowText(name).replace(/\s+/g, ' ');

  async function lineFor(url: string, id: string, expect_: RegExp) {
    mockServer(fleet([win, other]), { role: 'operator' });
    const { unmount } = renderPage(<ModulesPage />, { url });
    await screen.findByText(`Module ${id}`);
    await waitFor(() => expect(healthOf(id)).toMatch(expect_));
    const text = healthOf(id);
    unmount();
    return text.slice(text.indexOf('Needs attention') >= 0 ? text.indexOf('Needs attention') : text.indexOf('Works'));
  }

  it('network: "Works, with limits" and the hint, for all agents, the system and the agent', async () => {
    const all = await lineFor('/modules', 'agent.network', /Works, with limits/);
    const sys = await lineFor('/modules?scope_type=system&scope_id=sys-e2e', 'agent.network', /Works, with limits/);
    const one = await lineFor('/modules?scope_type=agent&scope_id=win-e2e', 'agent.network', /Works, with limits/);
    expect(all).toContain('Run the agent elevated for full coverage');
    expect(sys).toBe(all);
    expect(one).toContain('image path readable for 21 of 45');
    expect(all).not.toMatch(/Needs attention/);
  });

  it('powershell: "Needs attention on 1 agent" in every scope', async () => {
    const all = await lineFor('/modules', 'agent.powershell', /Needs attention/);
    const sys = await lineFor('/modules?scope_type=system&scope_id=sys-e2e', 'agent.powershell', /Needs attention/);
    const one = await lineFor('/modules?scope_type=agent&scope_id=win-e2e', 'agent.powershell', /Needs attention/);
    expect(all).toMatch(/^Needs attention on 1 agent/);
    expect(sys).toBe(all);
    expect(one).toBe(all);
  });

  it('shares the agent reports with the agent pages and fetches each once', async () => {
    const { calls } = mockServer(fleet([win, other]), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.network' });
    await waitFor(() => expect(healthOf('agent.network')).toMatch(/Works, with limits/));
    await screen.findByText('Configuration');
    const count = (path: string) => calls.filter((c) => c.method === 'GET' && c.path === path).length;
    expect(count('/agents')).toBe(1);
    expect(count('/agents/win-e2e')).toBe(1);
    expect(count('/agents/win-ok')).toBe(1);
  });

  it('opening a module for one agent asks for its config and the agent list once', async () => {
    const { calls } = mockServer([...fleet([win, other]), { path: '/agents/win-e2e/config', body: { source_scope: {} } }], { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?module=agent.network&scope_type=agent&scope_id=win-e2e' });
    await screen.findByText('Configuration');
    await waitFor(() => expect(calls.some((c) => c.path === '/agents/win-e2e/config')).toBe(true));
    const count = (path: string) => calls.filter((c) => c.method === 'GET' && c.path === path).length;
    expect(count('/agents/win-e2e/config')).toBe(1);
    expect(count('/agents')).toBe(1);
    expect(count('/agents/win-e2e')).toBe(1);
  });

  it('above 25 agents the all-agents line stays a neutral count and points to a system or agent', async () => {
    const many = Array.from({ length: 26 }, (_, i) => mk(`h-${i}`));
    const { calls } = mockServer(fleet(many), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules' });
    await screen.findByText('Module agent.network');
    await waitFor(() => expect(healthOf('agent.network')).toMatch(/Works on 2 of 2 agents/));
    expect(calls.some((c) => /^\/agents\/h-/.test(c.path))).toBe(false);
  });

  it('above 25 agents the line comes from the catalog\'s verdict counts, without loading any agent', async () => {
    const many = Array.from({ length: 26 }, (_, i) => mk(`h-${i}`));
    const counts = (c: Record<string, number>) => ({ windows: { agents: 26, off: 0, working: 0, limited: 0, needs_attention: 0, not_available: 0, ...c } });
    const big = page([
      { ...entry('agent.network', { windows: { x: { supported: 26 } } }, 26), health_summary: counts({ working: 20, limited: 6 }) },
      { ...entry('agent.powershell', { windows: { x: { supported: 24, unavailable: 2 } } }, 26), health_summary: counts({ working: 21, limited: 3, needs_attention: 2 }) },
    ]);
    const { calls } = mockServer([{ path: '/module-catalog', body: big }, ...fleet(many).slice(1)], { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules' });
    await screen.findByText('Module agent.powershell');
    await waitFor(() => expect(healthOf('agent.powershell')).toMatch(/Needs attention on 2 agents.*Works with limits on 3 agents · Select a system or an agent for the reason/));
    expect(healthOf('agent.network')).toMatch(/Works, with limits.*Works with limits on 6 agents/);
    expect(screen.getAllByText('Needs attention on 2 agents')[0]).toHaveClass('tone-warn');
    expect(calls.some((c) => /^\/agents\/h-/.test(c.path))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Readable reasons, one tone principle, the instructions the agent sends
// ---------------------------------------------------------------------------

const SEC_DETAIL =
  "Win32 error 5 (ERROR_ACCESS_DENIED): Odmowa dostępu. — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573): `Add-LocalGroupMember -SID S-1-5-32-573 -Member <agent account>` and restart the agent; run the agent as a service";
const SBL = "policy not enabled: only script blocks PowerShell itself flags as suspicious are logged (4104 warning); enable 'Turn on PowerShell Script Block Logging' (Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell) or, as Administrator: New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Set-ItemProperty -Name EnableScriptBlockLogging -Value 1";
const FIM_HEALTH = 'max_files (50000) reached; some files are not tracked | 2 path(s) unreadable (e.g. C:\\Windows\\System32\\config\\SAM: Access is denied. (os error 5); C:\\Users\\a.b\\NTUSER.DAT: Access is denied.)';

describe('firstSentence', () => {
  it('does not stop at abbreviations, dots in paths, file names, versions or commands', () => {
    expect(firstSentence('2 path(s) unreadable (e.g. C:\\Windows\\System32\\config\\SAM). Run elevated.')).toBe('2 path(s) unreadable (e.g. C:\\Windows\\System32\\config\\SAM).');
    expect(firstSentence('unreadable, e.g. /etc/shadow and so on, etc. Install it.')).toBe('unreadable, e.g. /etc/shadow and so on, etc.');
    expect(firstSentence('logs, etc. and more. Next.')).toBe('logs, etc. and more.');
    expect(firstSentence('Needs i.e. a service. Start it.')).toBe('Needs i.e. a service.');
    expect(firstSentence('Installed v1.2.3 of agent.exe in C:\\Program Files\\x.y\\. Restart it.')).toBe('Installed v1.2.3 of agent.exe in C:\\Program Files\\x.y\\.');
    expect(firstSentence('prefer A vs. B items. Done')).toBe('prefer A vs. B items.');
    expect(firstSentence('Polling every 2 s instead of kernel events. Install auditd.')).toBe('Polling every 2 s instead of kernel events.');
    expect(firstSentence('x'.repeat(300), 50).length).toBeLessThanOrEqual(50);
  });
});

describe('explainReason: complete sentences', () => {
  // the strings the collectors emit (ilios-platform-windows: powershell.rs, eventlog/mod.rs, host.rs)
  const ML_DETAIL = "policy not enabled (no 4103 events); enable 'Turn on Module Logging' with module name '*' or, as Administrator: New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames' -Force | New-ItemProperty -Name '*' -Value '*'";
  const HINT_NOT_ELEVATED = 'the account is an administrator but the process is not elevated: run the agent as a service (LocalSystem) or from an elevated shell';
  const SEC_ELEVATED = `Win32 error 5 (ERROR_ACCESS_DENIED): Odmowa dostępu. — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573): \`Add-LocalGroupMember -SID S-1-5-32-573 -Member <agent account>\` and restart the agent; ${HINT_NOT_ELEVATED}`;
  const rows: [string, string, string | undefined, string, string | undefined][] = [
    ['module logging', ML_DETAIL, 'Module logging', 'Module logging: the policy is not enabled (no 4103 events).', "Enable 'Turn on Module Logging' with module name '*', or run this command as Administrator."],
    ['script block logging', SBL, 'Script block logging', 'Script block logging: the policy is not enabled — only script blocks PowerShell itself flags as suspicious are logged (4104 warning).', "Enable 'Turn on PowerShell Script Block Logging' (Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell), or run this command as Administrator."],
    ['transcription', "policy 'Turn on PowerShell Transcription' not enabled (optional; transcripts are files, not collected by ILIOS)", 'Transcription', "Transcription: the policy 'Turn on PowerShell Transcription' is not enabled (optional; transcripts are files, not collected by ILIOS).", undefined],
    ['disabled channel', 'channel is disabled; enable it from an elevated shell: wevtutil sl "Security" /e:true', 'Security event log', 'Security event log: the channel is disabled.', 'Enable the channel by running this command from an elevated shell.'],
    ['disabled operational log', 'Microsoft-Windows-PowerShell/Operational is disabled; enable as Administrator: wevtutil sl "Microsoft-Windows-PowerShell/Operational" /e:true', 'PowerShell operational log', 'Microsoft-Windows-PowerShell/Operational is disabled.', 'Run this command as Administrator.'],
    ['security log denied, not elevated', SEC_ELEVATED, 'Security event log', "Access denied — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573).", "The agent's account is an administrator, but the agent process is not elevated. Run the agent as a service (LocalSystem) or start it from an elevated shell. If the agent runs under a regular account instead, add that account to 'Event Log Readers' with this command, then restart the agent."],
    ['security log denied, no elevation hint', `Win32 error 5 (ERROR_ACCESS_DENIED): Odmowa dostępu. — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573): \`Add-LocalGroupMember -SID S-1-5-32-573 -Member <agent account>\` and restart the agent; run the agent as LocalSystem / from an elevated Administrator shell`, 'Security event log', "Access denied — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573).", 'Run this command as Administrator, then restart the agent. Run the agent as LocalSystem / from an elevated Administrator shell.'],
    ['channel ACL', 'ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it; run as LocalSystem or add the account to \'Event Log Readers\'', 'System event log', 'Access denied — the channel ACL does not allow this account to read it.', "Run as LocalSystem or add the account to 'Event Log Readers'."],
    ['not installed', 'Sysmon is not installed (Nie można odnaleźć określonego kanału)', 'Sysmon event log', 'Sysmon is not installed (Nie można odnaleźć określonego kanału).', undefined],
    ['settings', 'disabled by settings (rescan_interval_secs = 0)', 'File rescan', 'File rescan: disabled by settings (rescan_interval_secs = 0).', undefined],
    ['no sources', 'no log sources configured', 'Log file tail', 'Log file tail: no log sources configured.', undefined],
    ['without a subject', 'channel is disabled; enable it', undefined, 'The channel is disabled.', 'Enable the channel.'],
  ];
  it.each(rows)('%s', (_name, detail, subject, sentence, action) => {
    const x = explainReason(detail, subject);
    expect(x.sentence).toBe(sentence);
    expect(x.action).toBe(action);
    expect(x.sentence).toMatch(/^\p{Lu}.*[.!?]$/u);
    if (x.action) expect(x.action).toMatch(/^\p{Lu}.*[.!?]$/u);
    expect(x.full).toBe(detail.replace(/\s+/g, ' '));
  });

  it('names a capability for the subject', () => {
    expect(capabilityName('powershell.module_logging')).toBe('Module logging');
    expect(capabilityName('eventlog.channel:Security')).toBe('Security event log');
    expect(capabilityName('file.realtime')).toBe('File realtime');
  });
});

describe('explainReason', () => {
  it('Security log: plain English first, the requirement next, the command apart, the raw text kept', () => {
    const x = explainReason(SEC_DETAIL);
    expect(x.short).toBe("Access denied — the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573)");
    expect(x.short).not.toMatch(/Odmowa|Win32|Add-LocalGroupMember/);
    expect(x.command).toBe('Add-LocalGroupMember -SID S-1-5-32-573 -Member <agent account>');
    expect(x.remedy).toBe('restart the agent; run the agent as a service');
    expect(x.full).toBe(SEC_DETAIL);
    expect(x.osError).toBe(true);
  });

  it('PowerShell posture: a short reason in the line, the whole command (not cut) apart', () => {
    const x = explainReason(SBL);
    expect(x.short).toBe('policy not enabled: only script blocks PowerShell itself flags as suspicious are logged (4104 warning)');
    expect(x.command).toBe("New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Set-ItemProperty -Name EnableScriptBlockLogging -Value 1");
    expect(x.remedy).toMatch(/^enable 'Turn on PowerShell Script Block Logging'/);
    expect(explainReason('channel is disabled; enable it from an elevated shell: wevtutil sl "Security" /e:true')).toMatchObject({ short: 'channel is disabled', command: 'wevtutil sl "Security" /e:true' });
  });

  it('names the plain English error when a remedy follows, and leaves plain texts alone', () => {
    expect(explainReason('Access is denied. (os error 5) — run the agent elevated').short).toBe('Access denied — run the agent elevated');
    expect(explainReason('Access is denied. (os error 5)').short).toBe('Access is denied.');
    expect(explainReason('ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it; run as LocalSystem').short).toBe('Access denied — the channel ACL does not allow this account to read it');
    expect(explainReason('Win32 error 5 (ERROR_ACCESS_DENIED): Odmowa dostępu.').short).toBe('Access denied');
    expect(explainReason('Security: unavailable — Win32 error 5 (ERROR_ACCESS_DENIED): Odmowa dostępu. — the Security log requires Administrator').short).toBe('Security: unavailable — Access denied — the Security log requires Administrator');
    expect(explainReason('auditd is not running')).toMatchObject({ short: 'auditd is not running', command: undefined, remedy: undefined, osError: false });
  });

  it('File integrity keeps its whole reason', () => {
    expect(explainReason('2 path(s) unreadable (e.g. C:\\a\\b.txt: Access is denied. (os error 5)). Run elevated.').short).toBe('2 path(s) unreadable (e.g. C:\\a\\b.txt: Access is denied. (os error 5)).');
  });
});

describe('one tone principle: orange only when the main source is completely unavailable', () => {
  const cap = (id: string, status: string, detail = '', extra: Record<string, unknown> = {}) => ({ id, status, mechanism: '', detail, requires_privilege: false, ...extra });
  const rep = (caps: unknown[], health: Record<string, unknown> = { state: 'healthy', detail: '', errors: 0 }) =>
    ({ manifest: { id: 'm' }, enabled: true, capabilities: caps, health }) as unknown as import('../../api/types').ModuleReport;
  const e = entry('m', { windows: { x: { supported: 1 } } }, 1);
  const line = (r: ReturnType<typeof rep>) => catalogHealth(e, '', { scoped: { agents: 1, reports: [r] } });

  it('Event Log: the Security log cannot be read at all → orange, with the requirement first', () => {
    const h = line(rep([cap('eventlog.channel:Application', 'supported'), cap('eventlog.channel:Security', 'unavailable', SEC_DETAIL, { requires_privilege: true })]));
    expect(h).toMatchObject({ tone: 'warn', text: 'Needs attention on 1 agent', detail: expect.stringMatching(/^Access denied — the Security log requires Administrator/), fix: true });
    expect(h.detail).not.toMatch(/Odmowa|Add-LocalGroupMember/);
  });

  it('File system changes: one denied directory of several → muted with the elevation hint; none watchable → orange', () => {
    const some = rep([
      cap('file.watch:C:\\Data', 'supported'),
      cap('file.watch:C:\\Secure', 'unavailable', 'Access is denied. (os error 5) — run the agent elevated', { requires_privilege: true }),
      cap('file.changes', 'limited', '1 of 2 configured directories can be watched'),
    ]);
    expect(line(some)).toMatchObject({ tone: 'muted', text: 'Works, with limits', detail: `Access denied — run the agent elevated · ${ELEVATION_HINT}` });
    const none = rep([cap('file.watch:C:\\Secure', 'unavailable', 'Access is denied. (os error 5) — run the agent elevated', { requires_privilege: true }), cap('file.changes', 'unavailable', 'none of the configured directories can be watched')]);
    expect(line(none)).toMatchObject({ tone: 'warn' });
  });

  it('File integrity: partly unreadable paths (capability and degraded health) → muted with the hint; the reason is whole', () => {
    const r = rep(
      [cap('file.integrity', 'limited', 'unreadable without elevated privileges: C:\\Windows\\System32\\config\\SAM (Access is denied. (os error 5))', { requires_privilege: true }), cap('file.realtime', 'supported')],
      { state: 'degraded', detail: FIM_HEALTH, errors: 0 },
    );
    expect(reportFindings(r).every((f) => f.impact === 'limit')).toBe(true);
    const h = line(r);
    expect(h).toMatchObject({ tone: 'muted', text: 'Works, with limits' });
    expect(h.detail).toMatch(/^File integrity: unreadable without elevated privileges: C:\\Windows\\System32\\config\\SAM/);
    expect(h.detail).toContain(ELEVATION_HINT);
    // the health text alone: "(e.g. …)" is no sentence end
    const only = rep([cap('file.integrity', 'supported')], { state: 'degraded', detail: '2 path(s) unreadable (e.g. C:\\x: Access is denied.)', errors: 0 });
    expect(line(only)).toMatchObject({ tone: 'muted', detail: `2 path(s) unreadable (e.g. C:\\x: Access is denied.) · ${ELEVATION_HINT}` });
    // nothing readable at all is orange
    expect(line(rep([cap('file.integrity', 'unavailable', 'no configured path is readable; denied: [C:\\a], missing: []')]))).toMatchObject({ tone: 'warn' });
  });

  it('PowerShell posture: the one-line reason has no command, and the line offers how to fix', () => {
    const h = line(rep([cap('powershell.operational_channel', 'supported'), cap('powershell.script_block_logging', 'unavailable', SBL)]));
    expect(h).toMatchObject({ tone: 'warn', fix: true, detail: 'Script block logging: the policy is not enabled — only script blocks PowerShell itself flags as suspicious are logged (4104 warning).' });
    expect(h.detail).not.toMatch(/New-Item|Set-ItemProperty/);
    expect(h.detail!.length).toBeLessThanOrEqual(200);
  });

  it('groups identical findings of several agents once, with the command whole', () => {
    const ag = (id: string, caps: unknown[]) => ({ id, name: id, hostname: id, modules: [{ ...rep(caps), manifest: { id: 'm' } }] }) as unknown as Agent;
    const bad = [cap('powershell.script_block_logging', 'unavailable', SBL)];
    const groups = groupFindings('m', [ag('a1', bad), ag('a2', bad), ag('a3', [cap('powershell.script_block_logging', 'supported')])]);
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({ hosts: ['a1', 'a2'], capabilities: ['powershell.script_block_logging'] });
    expect(groups[0]!.explained.command).toMatch(/EnableScriptBlockLogging -Value 1$/);
  });
});

describe('Modules — the instructions in the detail panel and the undecided scope', () => {
  afterEach(() => vi.unstubAllGlobals());
  const cap = (id: string, status: string, detail = '', extra: Record<string, unknown> = {}) => ({ id, status, mechanism: '', detail, requires_privilege: false, ...extra });
  const report = (id: string, caps: unknown[]) => ({ manifest: { id }, enabled: true, capabilities: caps, health: { state: 'healthy', detail: '', errors: 0 } });
  const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
  const host = (id: string, sbl: string) => ({ id, system_id: 'sys-e2e', name: id, hostname: id, os_family: 'windows', modules: [report('agent.powershell', [cap('powershell.script_block_logging', sbl === '' ? 'supported' : 'unavailable', sbl)])] });
  const agents = [host('win-1', SBL), host('win-2', SBL), host('win-ok', '')];
  const fleet = (): MockRoute[] => [
    { path: '/module-catalog', body: page([entry('agent.powershell', { windows: { x: { supported: 3 } } }, 3), entry('db.query', { windows: { x: { unavailable: 3 } } }, 3)]) },
    { path: '/systems', body: page([{ id: 'sys-e2e', name: 'e2e' }]) },
    { path: '/agents', body: page(agents) },
    { path: /^\/agents\/[^/]+$/, body: (req: { path: string }) => agents.find((a) => `/agents/${a.id}` === req.path) },
    { path: '/module-configs', body: page([{ id: 'c1', scope_type: 'global', scope_id: null, module_id: 'db.query', enabled: false, settings: {}, updated_at: '2026-12-18T10:00:00Z' }]) },
    { path: '/agent-policies', body: page([]) },
  ];

  it('"Show how to fix" opens the detail with the command whole, a copy button, once for identical hosts', async () => {
    mockServer(fleet(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules' });
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    const link = await screen.findByRole('button', { name: /Show how to fix/ });
    const row = screen.getByText('Module agent.powershell').closest('tr')!;
    expect(row.textContent).not.toMatch(/New-Item/);
    await userEvent.click(link);
    expect(await screen.findByText('What needs attention')).toBeInTheDocument();
    expect(screen.getByText(/On win-1, win-2$/)).toBeInTheDocument();
    expect(screen.getAllByText(/^New-Item 'HKLM:.*EnableScriptBlockLogging -Value 1$/)).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
    expect(screen.getByText('Message from the agent')).toBeInTheDocument();
    // scrolled once, to the section that is in the DOM by then (not before the reports had rendered it)
    await waitFor(() => expect(scroll).toHaveBeenCalledTimes(1));
    expect(scroll.mock.contexts[0]).toBe(document.getElementById('module-findings'));
    delete (Element.prototype as { scrollIntoView?: unknown }).scrollIntoView;
  });

  it('"One agent" without an agent shows the same lines as "All agents", a prompt and a neutral panel', async () => {
    mockServer(fleet(), { role: 'operator' });
    const all = renderPage(<ModulesPage />, { url: '/modules?module=db.query' });
    const row = (n: string) => screen.getAllByText(`Module ${n}`).map((x) => x.closest('tr')).find(Boolean)!;
    await waitFor(() => expect(row('db.query').textContent).toMatch(/Turned off/));
    const norm = (n: string) => row(n).querySelector('.cap-health')!.textContent!.replace(/\s+/g, ' ');
    const want = [norm('agent.powershell'), norm('db.query')];
    all.unmount();
    renderPage(<ModulesPage />, { url: '/modules?module=db.query&scope_type=agent' });
    await waitFor(() => expect(row('db.query').textContent).toMatch(/Turned off/));
    expect([norm('agent.powershell'), norm('db.query')]).toEqual(want);
    expect(screen.getByText('Choose an agent to see and change its settings')).toBeInTheDocument();
    expect(screen.getByText('Choose an agent to see and change its settings.')).toBeInTheDocument();
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Customise for/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Where this module is customised')).not.toBeInTheDocument();
  });
});

describe('catalog row: the same cleaned sentence as the detail panel', () => {
  const ML = "policy not enabled (no 4103 events); enable 'Turn on Module Logging' with module name '*' or, as Administrator: New-Item 'HKLM:\\x' -Force";
  const scoped = (caps: unknown[], health: Record<string, unknown> = { state: 'healthy', detail: '', errors: 0 }) => ({
    scoped: { agents: 1, reports: [{ manifest: { id: 'm' }, enabled: true, capabilities: caps, health }] },
  }) as unknown as Parameters<typeof catalogHealth>[2];
  const entry = { manifest: { id: 'm', name: 'M' }, agents_reporting: 1 } as unknown as Parameters<typeof catalogHealth>[0];

  it('a capability fragment gets the capability name as subject and loses no meaning', () => {
    const h = catalogHealth(entry, '', scoped([{ id: 'powershell.module_logging', status: 'unavailable', detail: ML, mechanism: '', requires_privilege: false }]));
    expect(h.detail).toBe('Module logging: the policy is not enabled (no 4103 events).');
    expect(h.detail).not.toMatch(/New-Item/);
  });

  it('capability ids inside a health text are shown by their human names', () => {
    const detail = 'logging gaps: powershell.script_block_logging, powershell.module_logging, powershell.downgrade_protection';
    const h = catalogHealth(entry, '', scoped([{ id: 'powershell.module_logging', status: 'supported', detail: '', mechanism: '', requires_privilege: false }], { state: 'degraded', detail, errors: 0 }));
    expect(h.detail).toBe('Logging gaps: script block logging, module logging, downgrade protection.');
    expect(h.detail).not.toMatch(/powershell\.\w+_/);
    expect(explainReason(detail).full).toBe(detail);
  });
});
