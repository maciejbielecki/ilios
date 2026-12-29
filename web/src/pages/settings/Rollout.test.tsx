import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Rollout, StagedAgentUpdate } from '../../api/operations';
import { apiError, meWith, mockServer, renderPage, type MockRoute } from '../../test/harness';
import updates from '../../test/fixtures/reports/agent-updates.json';
import { AgentUpdatesTab } from './AgentUpdatesTab';
import { memberCounts, memberWord, newPlan, offerWord, planOf, rolloutSentence, rolloutSteps, waitsForHands } from './rolloutText';
import { updateProgress } from './updateProgress';

const counts = { waiting: 0, installing: 0, updated: 0, healthy: 0, failed: 0, silent: 0, total: 0 };
const ro = (o: Partial<Rollout> = {}): Rollout => ({
  state: 'running', reason: '', stage: 1,
  stages: [{ test_group: true, percent: null }, { test_group: false, percent: 10 }, { test_group: false, percent: 100 }],
  stage_started_at: null, counts: { ...counts, healthy: 2, installing: 1, total: 3 }, test_agents: ['a1'], test_system_id: null, soak_minutes: 60, max_failed_percent: 10,
  created_by: null, created_at: '2026-12-23T08:00:00Z', updated_at: '2026-12-23T09:00:00Z', ...o,
});
const build = (rollout: Rollout | null): StagedAgentUpdate => ({ ...(updates.items[0] as unknown as StagedAgentUpdate), id: 'u1', version: '2.0.0', os: 'linux', enabled: true, rollout });
const stopped = ro({ state: 'stopped', reason: '1 of 3 computers failed. …', counts: { ...counts, healthy: 2, failed: 1, total: 3 } });
const member = { agent_id: 'a1', name: 'web-01', agent_version: '1.0.0', stage: 0, state: 'failed', detail: 'went back to version 1.0.0', offered_at: null, started_at: null, updated_at: null };
const server = (r: Rollout | null, more: MockRoute[] = [], role: 'admin' | 'operator' = 'admin') =>
  mockServer(
    [
      ...more,
      { path: '/agent-updates', body: { ...updates, items: [build(r)] } },
      { path: '/agent-updates/u1/rollout', body: { ...r, agents: r?.state === 'stopped' ? [member] : [] } },
      { path: '/agents', body: { items: [{ id: 'a1', name: 'web-01', hostname: 'web-01', os_family: 'linux', arch: 'x86_64', status: 'active', online: true, agent_version: '1.0.0' }], total: 1, limit: 500, offset: 0 } },
      { path: '/settings', body: { 'agents.update_rollout': { value: 'staged', default: 'all_at_once' } } },
    ],
    { role },
  );

afterEach(() => vi.unstubAllGlobals());

describe('for whom a stage waits', () => {
  const waiting_for = [{ agent_id: 'a1', name: 'web-01', online: true }, { agent_id: 'a2', name: 'laptop-7', online: false }];
  const show = (r: Rollout) => {
    server(r, [{ path: '/agent-updates/u1/rollout', body: { ...r, agents: [{ ...member, stage: 1, state: 'installing', detail: '' }] } }]);
    renderPage(<AgentUpdatesTab />, { url: '/settings?tab=updates' });
  };

  it('names the computers, leads to them and says which are switched off', async () => {
    show(ro({ waiting_for }));
    const list = within(await screen.findByRole('list', { name: 'This stage waits for these computers' }));
    await waitFor(() => expect(list.getAllByRole('listitem').map((li) => li.textContent)).toEqual(['web-01 Installing', 'laptop-7 switched off']));
    expect(list.getByRole('link', { name: 'laptop-7' })).toHaveAttribute('href', '/agents/a2');
  });

  it('says nothing for an older server or a paused rollout', async () => {
    show(ro({ state: 'paused', waiting_for }));
    await screen.findByText(/is paused/);
    expect(screen.queryByText('This stage waits for these computers')).not.toBeInTheDocument();
  });
});

describe('a rollout in words', () => {
  it('says where it is', () => {
    expect(rolloutSentence(ro(), '2.0.0').text).toBe('Version 2.0.0 goes out in stages, now in stage 2 of 3. The next stage begins by itself when the updated computers have worked for 1 h.');
    expect(rolloutSentence(ro({ stage: null }), '2.0.0').text).toMatch(/first computers are being chosen/);
    expect(rolloutSentence(stopped, '2.0.0')).toMatchObject({ tone: 'bad', text: 'ILIOS stopped version 2.0.0, because 1 of 3 computers has a problem with it. No other computer gets it.' });
    // those that failed came back meanwhile
    expect(rolloutSentence({ ...stopped, counts: { ...counts, healthy: 3, total: 3 } }, '2.0.0').text).toMatch(/you can continue/);
  });

  it('marks the stage where it stopped', () => {
    expect(rolloutSteps(ro()).map((s) => [s.label, s.state])).toEqual([['Test group', 'done'], ['10% of the computers', 'current'], ['All computers', 'upcoming']]);
    expect(rolloutSteps(stopped)[1]?.state).toBe('failed');
    expect(rolloutSteps(ro({ state: 'done', stage: 2 })).every((s) => s.state === 'done')).toBe(true);
  });

  it('says who is offered a build', () => {
    expect([offerWord(null, true), offerWord(ro({ state: 'done' }), true), offerWord(ro({ state: 'aborted' }), true), offerWord(ro(), false)].map((w) => w.word)).toEqual(['To everybody', 'To everybody', 'To nobody, given up', 'To nobody']);
  });

  it('checks a plan as the server does', () => {
    expect(planOf(newPlan())).toEqual({ plan: { test_agents: [], test_system_id: null, percents: [10, 50], soak_minutes: 60, max_failed_percent: 10 }, errors: {} });
    for (const percents of ['', '50, 10', '0', '10, 10', '1 2 3 4 5 6', '10.5', 'x']) expect(planOf({ ...newPlan(), percents }).errors.percents, percents).toBeTruthy();
    expect(Object.keys(planOf({ ...newPlan(), test: 'agents', max_failed_percent: '60' }).errors)).toEqual(['max_failed_percent', 'test_agents']);
  });

  it('keeps computers that need a person apart, and survives a state it does not know', () => {
    const r = { ...stopped, counts: { ...stopped.counts, manual: 4, total: 8, rebooting: 1 } };
    // the limit counts only those that can update themselves
    expect(rolloutSentence(r, '2.0.0').text).toMatch(/because 1 of 4 computers has/);
    expect(memberCounts(r)).toEqual([['failed', 1], ['manual', 4], ['healthy', 2], ['rebooting', 1]]);
    expect(memberWord('manual')).toBe('To be installed by hand');
    expect(memberWord('rebooting')).toBe('Rebooting');
    // a server without the state
    expect(memberCounts(ro())).toEqual([['installing', 1], ['healthy', 2]]);
    const waits = ro({ counts: { ...counts, manual: 1, total: 1 } });
    expect(waitsForHands(waits, [{ ...member, stage: 1, state: 'manual' }])).toBe(true);
    expect(waitsForHands(ro(), [{ ...member, stage: 1, state: 'manual' }])).toBe(false);
  });

  it('expects no update from a build that is stopped', () => {
    const a = { id: 'a', os_family: 'linux', arch: build(null).arch, status: 'active', online: true, agent_version: '1.0.0' } as never;
    expect(updateProgress([a], [build(null)]).waiting).toHaveLength(1);
    expect(updateProgress([a], [build(stopped)]).waiting).toHaveLength(0);
  });
});

describe('Agent updates in stages', () => {
  it('says why it stopped, what to do, and continues after a question', async () => {
    const { calls } = server(stopped, [{ method: 'POST', path: '/agent-updates/u1/rollout/continue', body: ro() }]);
    renderPage(<AgentUpdatesTab />);
    expect(await screen.findByText(/ILIOS stopped version 2.0.0, because 1 of 3/)).toBeInTheDocument();
    expect(await screen.findByText('went back to version 1.0.0')).toBeInTheDocument();
    expect(screen.getByText(/The build is faulty: give up and publish a corrected build/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    const ask = await screen.findByRole('alertdialog').catch(() => screen.findByRole('dialog'));
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await userEvent.click(within(ask).getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/agent-updates/u1/rollout/continue')).toBe(true));
  });

  it('says what to do with computers that do not update themselves, and why a download is late', async () => {
    const r = ro({ counts: { ...counts, installing: 1, manual: 1, total: 2 } });
    mockServer([
      { path: '/agent-updates', body: { ...updates, items: [build(r)] } },
      { path: '/agent-updates/u1/rollout', body: { ...r, agents: [{ ...member, state: 'manual', detail: 'does not install updates itself' }, { ...member, agent_id: 'a2', name: 'db-02', stage: 1, state: 'installing', detail: 'no space left' }] } },
    ]);
    renderPage(<AgentUpdatesTab />);
    expect(await screen.findByText('Computers where you install it by hand')).toBeInTheDocument();
    expect(screen.getByText(/They do not count as failed/)).toHaveTextContent('allow_package_updates = true');
    expect(screen.getByTestId('rollout-manual')).toHaveTextContent('1');
    expect(screen.queryByText('Computers with a problem')).not.toBeInTheDocument();
    await userEvent.click(screen.getByText('Computers in the stages so far'));
    expect(screen.getByText(/no space left/)).toBeInTheDocument();
  });

  it('pauses at once', async () => {
    const { calls } = server(ro(), [{ method: 'POST', path: '/agent-updates/u1/rollout/pause', body: ro({ state: 'paused' }) }]);
    renderPage(<AgentUpdatesTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Pause' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/agent-updates/u1/rollout/pause')).toBe(true));
    expect(await screen.findByText('Rollout paused')).toBeInTheDocument();
  });

  it('operators see the progress without the buttons', async () => {
    server(ro(), [], 'operator');
    renderPage(<AgentUpdatesTab />);
    expect(await screen.findByTestId('rollout-healthy')).toHaveTextContent('2');
    expect(screen.queryByRole('button', { name: /Pause|Give up|Offer in stages/ })).not.toBeInTheDocument();
  });

  it('an upload follows the setting and sends the plan', async () => {
    const { calls } = server(null, [
      { path: '/auth/me', body: meWith({ confirmed_until: new Date(Date.now() + 600_000).toISOString() }) },
      { method: 'POST', path: '/agent-updates', status: 201, body: build(ro()) },
    ]);
    renderPage(<AgentUpdatesTab />);
    await userEvent.click(await screen.findByRole('button', { name: /Publish build/ }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('radio', { name: /In stages/ })).toBeChecked());
    await userEvent.type(within(dialog).getByLabelText(/^Version/), '2.0.0');
    fireEvent.change(within(dialog).getByLabelText(/^File/), { target: { files: [new File(['x'], 'agent.deb')] } });
    await userEvent.selectOptions(within(dialog).getByLabelText('Try it first on'), 'agents');
    expect(within(dialog).getByRole('button', { name: 'Upload' })).toBeDisabled();
    await userEvent.click(await within(dialog).findByRole('checkbox', { name: 'web-01' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Upload' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    const sent = calls.find((c) => c.method === 'POST')?.body as FormData;
    expect(JSON.parse(String(sent.get('rollout')))).toEqual({ test_agents: ['a1'], test_system_id: null, percents: [10, 50], soak_minutes: 60, max_failed_percent: 10 });
  });

  it('starts one for a build that is there and shows what the server refuses', async () => {
    const { calls } = server(null, [{ method: 'POST', path: '/agent-updates/u1/rollout', status: 409, body: apiError('rollout_active', 'this build is being rolled out already; abort that first') }]);
    renderPage(<AgentUpdatesTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Offer in stages' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Start' }));
    expect(await within(dialog).findByText(/being rolled out already/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({ percents: [10, 50] });
  });
});
