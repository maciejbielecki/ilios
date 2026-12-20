import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { mockServer, renderPage } from '../../test/harness';
import { page } from '../../test/fixtures/incidents';
import { healthyAi, overviewPayload } from '../../test/fixtures/overview';
import { buildDependencyGraph, GLOSSARY, STORIES } from './content';
import { NO_ACCESS, type OverviewFacts } from '../overview/model';
import HowItWorksPage from './HowItWorksPage';

const routes = [
  { path: '/dashboard/overview', body: overviewPayload({ total: 2, online: 2 }) },
  { path: '/incidents', body: page([]) },
  { path: '/remediations', body: page([]) },
  { path: '/notifications/deliveries', body: page([]) },
  { path: '/notifications/channels', body: page([]) },
  { path: '/notifications/policies', body: page([]) },
  { path: '/ai/status', body: { ...healthyAi, enabled: false } },
];

describe('HowItWorksPage', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows the pipeline with live numbers, the stories, the dependency graph and the glossary', async () => {
    window.localStorage.clear();
    mockServer(routes, { role: 'admin' });
    renderPage(<HowItWorksPage />, { url: '/how-it-works' });
    expect(await screen.findByRole('heading', { name: 'How ILIOS works' })).toBeInTheDocument();
    const live = await screen.findByRole('list', { name: 'The ILIOS pipeline with live numbers' });
    expect(within(live).getByText('Hosts')).toBeInTheDocument();
    for (const s of STORIES) expect(screen.getByRole('list', { name: s.title })).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'What feeds what in ILIOS' })).toBeInTheDocument();
    for (const g of GLOSSARY) expect(screen.getByText(g.term, { selector: 'dt' })).toBeInTheDocument();
    expect(GLOSSARY).toHaveLength(12);
    expect(screen.getAllByText('What it is.')).toHaveLength(7);
  });

  it('links glossary entries only to pages the user may open', async () => {
    mockServer(routes, { perms: ['dashboard:read', 'incidents:read'] });
    renderPage(<HowItWorksPage />, { url: '/how-it-works' });
    await screen.findByText('Incident', { selector: 'dt' });
    expect(screen.getByRole('link', { name: 'Open Incidents' })).toHaveAttribute('href', '/incidents');
    expect(screen.queryByRole('link', { name: 'Open Agents' })).not.toBeInTheDocument();
  });
});

describe('buildDependencyGraph', () => {
  const base: OverviewFacts = { overview: overviewPayload({ total: 1, online: 1 }), range: '24h', agents: null, stats: null, ai: null, channels: null, policies: null, failedDeliveries: null, unassignedSevere: null, approvals: null, actionsDone: null, access: NO_ACCESS };
  it('marks a source with no agent behind it as off, with a dashed edge', () => {
    const g = buildDependencyGraph(base);
    expect(g.nodes.find((n) => n.id === 'lin')!.tone).toBe('off');
    expect(g.nodes.find((n) => n.id === 'win')!.tone).toBe('ok');
    expect(g.edges.find((e) => e.from === 'lin')!.dashed).toBe(true);
    expect(g.edges.find((e) => e.from === 'win')!.dashed).toBeUndefined();
  });
  it('connects events to every rule family and the rules to incidents', () => {
    const g = buildDependencyGraph(base);
    expect(g.edges.filter((e) => e.from === 'events')).toHaveLength(4);
    expect(g.edges.filter((e) => e.to === 'incidents')).toHaveLength(4);
    expect(g.edges.filter((e) => e.from === 'incidents').map((e) => e.to)).toEqual(['ai', 'notify', 'response']);
  });
});
