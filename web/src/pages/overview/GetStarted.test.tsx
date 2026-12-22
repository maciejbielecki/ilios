import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { page } from '../../test/fixtures/incidents';
import { channels, healthyAi, policies } from '../../test/fixtures/overview';
import { buildSteps, GetStarted, notificationsConfigured, setupComplete, type SetupFacts } from './GetStarted';

const facts = (over: Partial<SetupFacts> = {}): SetupFacts => ({ agentCount: 0, channels: [], policies: [], mfaEnabled: false, ai: null, ...over });
const KEY = 'ilios.getStarted.dismissed.00000000-0000-0000-0000-0000000000aa';

const routes = (over: { agents?: number; ch?: unknown[]; pol?: unknown[]; ai?: unknown } = {}): MockRoute[] => [
  { path: '/agents', body: { items: [], total: over.agents ?? 0, limit: 1, offset: 0 } },
  { path: '/notifications/channels', body: page(over.ch ?? []) },
  { path: '/notifications/policies', body: page(over.pol ?? []) },
  { path: '/ai/status', body: over.ai ?? { ...healthyAi, enabled: false } },
];

describe('setup logic', () => {
  it('notifications count only when an enabled policy uses an enabled channel', () => {
    const ch = channels[0]!;
    const pol = { ...policies[0]!, channel_ids: [ch.id] };
    expect(notificationsConfigured([ch], [pol])).toBe(true);
    expect(notificationsConfigured([{ ...ch, enabled: false }], [pol])).toBe(false);
    expect(notificationsConfigured([ch], [{ ...pol, enabled: false }])).toBe(false);
    expect(notificationsConfigured([ch], [{ ...pol, channel_ids: ['other'] }])).toBe(false);
    expect(notificationsConfigured([], [])).toBe(false);
  });

  it('omits steps that cannot be evaluated and keeps AI optional', () => {
    const s = buildSteps(facts({ agentCount: null, channels: null, policies: null }), { enroll: false });
    expect(s.map((x) => x.id)).toEqual(['mfa']);
    const all = buildSteps(facts({ ai: { ...healthyAi, enabled: false } }), { enroll: true });
    expect(all.map((x) => x.id)).toEqual(['host', 'notify', 'mfa', 'ai']);
    expect(all.find((x) => x.id === 'ai')!.optional).toBe(true);
    expect(setupComplete(all)).toBe(false);
  });

  it('is complete once every required step is done, whatever the optional one says', () => {
    const s = buildSteps(facts({ agentCount: 2, channels: [channels[0]!], policies: [{ ...policies[0]!, channel_ids: [channels[0]!.id] }], mfaEnabled: true, ai: { ...healthyAi, enabled: false } }), { enroll: true });
    expect(setupComplete(s)).toBe(true);
    expect(s.find((x) => x.id === 'ai')!.done).toBe(false);
  });
});

describe('GetStarted', () => {
  beforeEach(() => window.localStorage.clear());
  afterEach(() => vi.unstubAllGlobals());

  it('shows the checklist on a fresh installation with links', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<GetStarted />);
    expect(await screen.findByRole('heading', { name: 'Get started' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Add your first computer' })).toHaveAttribute('href', '/agents/enroll');
    expect(screen.getByRole('link', { name: 'Get notified' })).toHaveAttribute('href', '/notifications');
    expect(screen.getByRole('link', { name: 'Protect your account with MFA' })).toHaveAttribute('href', '/profile');
    expect(screen.getByRole('link', { name: 'Turn on AI analysis' })).toHaveAttribute('href', '/ai');
  });

  it('omits steps the user may not perform', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<GetStarted />);
    await screen.findByRole('heading', { name: 'Get started' });
    expect(screen.queryByRole('link', { name: 'Add your first computer' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Get notified' })).toBeInTheDocument();
  });

  it('marks finished steps as done and keeps the list while MFA is open', async () => {
    const ch = channels[0]!;
    mockServer(routes({ agents: 1, ch: [ch], pol: [{ ...policies[0]!, channel_ids: [ch.id] }] }), { perms: ['agents:read', 'agents:enroll', 'integrations:read'] });
    renderPage(<GetStarted />);
    expect(await screen.findByRole('heading', { name: 'Get started' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Add your first computer' }).closest('li')).toHaveClass('is-done');
    expect(screen.getByRole('link', { name: 'Get notified' }).closest('li')).toHaveClass('is-done');
    expect(screen.getByRole('link', { name: 'Protect your account with MFA' }).closest('li')).not.toHaveClass('is-done');
  });

  it('remembers the dismissal per user', async () => {
    mockServer(routes(), { role: 'admin' });
    const { unmount } = renderPage(<GetStarted />);
    await userEvent.click(await screen.findByRole('button', { name: /Dismiss/ }));
    expect(screen.queryByRole('heading', { name: 'Get started' })).not.toBeInTheDocument();
    expect(window.localStorage.getItem(KEY)).toBe('1');
    unmount();
    mockServer(routes(), { role: 'admin' });
    renderPage(<GetStarted />);
    await screen.findByText('auth-loading').catch(() => undefined);
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole('heading', { name: 'Get started' })).not.toBeInTheDocument();
  });
});
