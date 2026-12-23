import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import type { QueryClient } from '@tanstack/react-query';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import {
  incidentDetail,
  incidentDetections,
  incidentEvents,
  incidentList,
  incidentTimeline,
  page,
  remPolicies,
} from '../../test/fixtures/incidents';
import IncidentDetailPage from './IncidentDetailPage';
import { IncidentPane } from './IncidentPane';

const UUID = incidentDetail.id;

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/incidents/INC-000001', body: incidentDetail },
    { path: `/incidents/${UUID}/timeline`, body: incidentTimeline },
    { path: `/incidents/${UUID}/events`, body: incidentEvents },
    { path: `/incidents/${UUID}/detections`, body: incidentDetections },
    // GET /incidents/{uuid}/analyses is a bare array on the server
    { path: `/incidents/${UUID}/analyses`, body: [] },
    { path: `/incidents/${UUID}/remediations`, body: page([]) },
    { path: '/remediation/policies', body: remPolicies },
    { path: '/ai/status', body: { enabled: true, local_only: false, routed_tasks: ['investigation'] } },
    { path: '/ai/models', body: page([]) },
    { path: '/incidents', body: page([]) },
    { path: '/users/assignable', body: [] },
  ];
}

/** A background refresh of everything, until the page has been drawn with its outcome. */
const refreshed = (qc: QueryClient) =>
  act(async () => {
    await qc.invalidateQueries();
    await new Promise((r) => setTimeout(r, 20));
  });

function renderDetail() {
  return renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001', routePath: '/incidents/:id' });
}

describe('IncidentDetailPage (live payloads)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('labels the old resolution of a reopened incident as previous, and keeps it for a resolved one', async () => {
    mockServer(routes([{ path: '/incidents/INC-000001', body: { ...incidentDetail, status: 'investigating', resolution: 'Rotated the key.' } }]), { role: 'admin' });
    const first = renderDetail();
    expect(await screen.findByText('Previous resolution')).toBeInTheDocument();
    expect(screen.getByText('Rotated the key.')).toHaveClass('muted');
    first.unmount();
    mockServer(routes([{ path: '/incidents/INC-000001', body: { ...incidentDetail, status: 'resolved', resolution: 'Rotated the key.' } }]), { role: 'admin' });
    renderDetail();
    expect(await screen.findByText('Resolution')).toBeInTheDocument();
    expect(screen.queryByText('Previous resolution')).not.toBeInTheDocument();
  });

  it('keeps the page, a comment and an open window when a refresh fails', async () => {
    let status = 200;
    const failing = (path: string, body: unknown): MockRoute => ({ path, status: () => status, body: () => (status === 200 ? body : apiError('internal_error', 'boom')) });
    mockServer(
      routes([
        failing('/incidents/INC-000001', incidentDetail),
        failing(`/incidents/${UUID}/events`, incidentEvents),
        failing(`/incidents/${UUID}/detections`, incidentDetections),
      ]),
      { role: 'admin' },
    );
    const { qc } = renderDetail();
    await userEvent.type(await screen.findByLabelText('Add comment'), 'half a thought');
    await userEvent.click(screen.getByRole('button', { name: 'Don’t alert again…' }));
    await userEvent.type(await screen.findByLabelText(/^Why/), 'our backup');
    status = 500;
    await refreshed(qc);
    expect(qc.getQueryState(['/incidents/INC-000001', {}])?.status).toBe('error');
    expect(screen.getByLabelText(/^Why/)).toHaveValue('our backup');
    expect(document.getElementById('inc-comment')).toHaveValue('half a thought');
  });

  it('keeps the rarely used facts behind More details', async () => {
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    await screen.findByRole('heading', { name: /Encoded PowerShell/ });
    expect(screen.queryByText('First event')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'More details' }));
    expect(screen.getByText('First event')).toBeInTheDocument();
    expect(screen.getByText('Incident id')).toBeInTheDocument();
  });

  it('does not claim that there is no harmless reason when the rule could not be loaded', async () => {
    let up = false;
    mockServer(routes([{ path: /^\/rules\//, status: () => (up ? 200 : 500), body: () => (up ? { id: 'x', false_positives: [] } : apiError('internal', 'x')) }]), { role: 'admin' });
    renderDetail();
    const text = await screen.findByText(/its known harmless reasons are missing here/);
    expect(screen.queryByText(/ILIOS knows no typical harmless reason/)).not.toBeInTheDocument();
    up = true;
    await userEvent.click(within(text).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText(/ILIOS knows no typical harmless reason/)).toBeInTheDocument();
  });

  it('opens on the Summary tab: header, assessment, activity; evidence and timeline are other tabs with counts', async () => {
    const { calls } = mockServer(routes(), { role: 'admin' });
    renderDetail();
    expect(await screen.findByRole('heading', { name: 'Encoded PowerShell command on WIN-HOST-01' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'PowerShell with encoded command' })).toHaveAttribute('href', '/rules/windows-powershell-encoded');
    expect(screen.getByRole('tab', { name: 'Summary' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Evidence \(\d+ events, \d+ detections\)/ })).toBeInTheDocument();
    expect(await screen.findByRole('tab', { name: 'Timeline (4)' })).toBeInTheDocument();
    // empty resolution facts are hidden
    expect(screen.queryByText('Resolution')).not.toBeInTheDocument();
    // activity block: decision and comment from the timeline, comment box
    expect(await screen.findByText('fi-a comment')).toBeInTheDocument();
    expect(screen.getByText('Decision: Benign (expected activity)')).toBeInTheDocument();
    expect(screen.getByLabelText('Add comment')).toBeInTheDocument();
    // the "What happened" picture of the Summary tab reads the same events and detections as the Evidence tab (one shared request each)
    expect(calls.filter((c) => c.path === `/incidents/${UUID}/events`).length).toBeLessThanOrEqual(1);

    await userEvent.click(screen.getByRole('tab', { name: /Evidence/ }));
    expect(await screen.findByText('Related events (1 of 8)')).toBeInTheDocument();
    expect(screen.getByText('Process started: powershell.exe (pid 24708)')).toBeInTheDocument();
    expect(await screen.findByText('Detections (1 of 8)')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('tab', { name: /Timeline/ }));
    expect(screen.getByRole('link', { name: 'INC-000002' })).toHaveAttribute('href', '/incidents/01a28571-12f0-7655-a961-e0f89e1b7cb8');
    const paths = calls.map((c) => c.path);
    expect(paths).toContain(`/incidents/${UUID}/analyses`);
    expect(paths.some((p) => p.startsWith('/incidents/INC-000001/'))).toBe(false);
  });

  it('links the agent and host facts to the agent\'s events', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderDetail();
    await screen.findByRole('heading', { name: 'Encoded PowerShell command on WIN-HOST-01' });
    const links = screen.getAllByRole('link').filter((l) => l.getAttribute('href')?.startsWith('/logs?agent='));
    expect(links.length).toBeGreaterThan(0);
    expect(links[0]).toHaveAttribute('href', `/logs?agent=${incidentDetail.agent_id}`);
  });

  it('shows the Timeline tab from ?tab= and collapses repeated detections', async () => {
    const repeated = Array.from({ length: 55 }, (_, i) => ({
      id: 100 + i, incident_id: UUID, ts: `2026-12-17T10:${String(i).padStart(2, '0')}:00Z`, kind: 'detection',
      actor_type: 'system', actor_name: '', summary: 'Detection', data: {},
    }));
    mockServer(
      routes().map((r) => (r.path === `/incidents/${UUID}/timeline` ? { ...r, body: page([...repeated, ...incidentTimeline.items]) } : r)),
      { role: 'viewer' },
    );
    renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001?tab=timeline', routePath: '/incidents/:id' });
    // a long history folds system noise: the 55 repeated detections wait behind one button
    await userEvent.click(await screen.findByRole('button', { name: 'Show 55 routine entries' }));
    expect(await screen.findByText('×55')).toBeInTheDocument();
    expect(document.querySelectorAll('.tl-summary')).toHaveLength(1 + incidentTimeline.items.length);
    await userEvent.click(screen.getByRole('button', { name: /Show 55 entries/ }));
    expect(screen.getByRole('button', { name: /Hide 55 entries/ })).toHaveAttribute('aria-expanded', 'true');
  });

  it('writes system actors, the opening rule, AI failures and confidence in words on the Timeline tab', async () => {
    const e = (id: number, kind: string, actor_type: string, actor_name: string, summary: string, data: Record<string, unknown> = {}) => ({
      id, incident_id: UUID, ts: `2026-12-17T10:0${id}:00Z`, kind, actor_type, actor_name, summary, data,
    });
    const items = [
      e(1, 'created', 'system', 'pipeline', 'Incident opened by rule windows-powershell-encoded', { rule_id: 'windows-powershell-encoded' }),
      e(2, 'notification', 'system', 'notifications', 'Notification incident_created: ops mail (sent)', { trigger: 'incident_created' }),
      e(3, 'ai_analysis', 'ai', 'ollama/llama3', 'AI investigation invalid output: expected value'),
      e(4, 'ai_analysis', 'ai', 'ollama/llama3', 'AI investigation: true positive (confidence 0.75) by ollama/llama3'),
    ];
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page(items) }]), { role: 'viewer' });
    renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001?tab=timeline', routePath: '/incidents/:id' });
    expect(await screen.findByText('Detection pipeline')).toBeInTheDocument();
    expect(screen.getByText('Notification service')).toBeInTheDocument();
    expect(screen.queryByText('pipeline')).not.toBeInTheDocument();
    // the incident the page loaded carries the rule's name; the id stays in the title
    const opened = screen.getByText('Incident opened by rule PowerShell with encoded command');
    expect(opened).toHaveAttribute('title', 'Rule id: windows-powershell-encoded');
    expect(screen.getByText('AI investigation returned an unusable answer')).toBeInTheDocument();
    expect(screen.getByText(/true positive \(75% confidence\)/)).toBeInTheDocument();
  });

  it('Resolve…: records the decision, then sets the status and resolution', async () => {
    const { calls } = mockServer(
      routes([
        { method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } },
        { method: 'PATCH', path: `/incidents/${UUID}`, body: { ...incidentDetail, status: 'closed' } },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    const dialog = await screen.findByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Resolve' });
    expect(submit).toBeDisabled();
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'accepted_risk');
    expect(within(dialog).getByText('Closed')).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/Justification/), 'Known admin tooling');
    await userEvent.click(submit);
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1));
    const writes = calls.filter((c) => c.method === 'POST' || c.method === 'PATCH');
    expect(writes.map((c) => c.method)).toEqual(['POST', 'PATCH']);
    expect(writes[0]!.body).toEqual({ decision: 'accepted_risk', note: 'Known admin tooling' });
    expect(writes[1]!.body).toEqual({ status: 'closed', resolution: 'Known admin tooling' });
    // the toast names the resulting status, not always "resolved"
    expect(await screen.findByText('Incident closed')).toBeInTheDocument();
  });

  it('Resolve…: prefills the justification with the resolution of a reopened incident, and it stays editable', async () => {
    const { calls } = mockServer(
      routes([
        { path: '/incidents/INC-000001', body: { ...incidentDetail, status: 'investigating', resolution: 'Rotated the key.' } },
        { method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } },
        { method: 'PATCH', path: `/incidents/${UUID}`, body: { ...incidentDetail, status: 'resolved' } },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    const dialog = await screen.findByRole('dialog');
    const note = within(dialog).getByLabelText(/Justification/);
    expect(note).toHaveValue('Rotated the key.');
    await userEvent.type(note, ' Again.');
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'true_positive');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1));
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual({ status: 'resolved', resolution: 'Rotated the key. Again.' });
  });

  it('preselects the outcome of the latest decision, unless the fixed target status excludes it', async () => {
    const dec = (id: number, ts: string, decision: string) => ({
      id, incident_id: UUID, ts, kind: 'decision', actor_type: 'user', actor_name: 'ann', summary: `Decision: ${decision}`, data: { decision, note: 'x' },
    });
    const items = [dec(1, '2026-12-17T10:00:00Z', 'false_positive'), dec(2, '2026-12-17T11:00:00Z', 'true_positive'), dec(3, '2026-12-17T12:00:00Z', 'escalate')];
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page(items) }]), { role: 'analyst' });
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    const dialog = await screen.findByRole('dialog');
    // newest outcome (escalate is not one) wins
    await waitFor(() => expect(within(dialog).getByLabelText(/Outcome/)).toHaveValue('true_positive'));
    // the operator's own pick is never overwritten
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'benign');
    expect(within(dialog).getByLabelText(/Outcome/)).toHaveValue('benign');
  });

  it('keeps the fixed target status when the earlier outcome does not lead to it', async () => {
    const items = [{ id: 1, incident_id: UUID, ts: '2026-12-17T10:00:00Z', kind: 'decision', actor_type: 'user', actor_name: 'ann', summary: 'Decision: benign', data: { decision: 'benign' } }];
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page(items) }]), { role: 'analyst' });
    renderDetail();
    await userEvent.selectOptions(await screen.findByLabelText('Status'), 'false_positive');
    const dialog = await screen.findByRole('dialog');
    await new Promise((r) => setTimeout(r, 50));
    expect(within(dialog).getByLabelText(/Outcome/)).toHaveValue('false_positive');
  });

  it('starts the outcome empty when the incident has no earlier decision', async () => {
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page([]) }]), { role: 'analyst' });
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    expect(within(await screen.findByRole('dialog')).getByLabelText(/Outcome/)).toHaveValue('');
  });

  it('starts the justification empty for an incident without an earlier resolution', async () => {
    mockServer(routes(), { role: 'analyst' });
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    expect(within(await screen.findByRole('dialog')).getByLabelText(/Justification/)).toHaveValue('');
  });

  it('keeps the last event and the age in the header line, with the absolute time in a title', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderDetail();
    await screen.findByRole('heading', { name: /Encoded PowerShell/ });
    const age = document.querySelector('.incident-age')!;
    expect(age).toHaveTextContent(/Opened .+ · last event /);
    const times = age.querySelectorAll('time');
    expect(times).toHaveLength(2);
    expect(times[0]).toHaveAttribute('dateTime', expect.stringContaining('2026-12-17T19:08:01'));
    expect(times[1]).toHaveAttribute('dateTime', expect.stringContaining('2026-12-17T19:16:35'));
    expect(times[1]!.getAttribute('title')).toContain('2026-12-17T19:16:35');
  });

  it('gives the header selects accessible names and names the system and agent links', async () => {
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    await screen.findByRole('heading', { name: /Encoded PowerShell/ });
    expect(screen.getByRole('combobox', { name: 'Status' })).toHaveValue('open');
    expect(screen.getByRole('combobox', { name: 'Severity' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Assignee' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'e2e' })).toHaveAttribute('href', `/systems/${incidentDetail.system_id}`);
    expect(screen.getByRole('link', { name: 'win-e2e' })).toHaveAttribute('href', `/agents/${incidentDetail.agent_id}`);
  });

  it('names an agent by its host when the API sent no agent name, never by the UUID', async () => {
    mockServer(
      routes([{ path: '/incidents/INC-000001', body: { ...incidentDetail, agent_name: incidentDetail.agent_id } }]),
      { role: 'viewer' },
    );
    renderDetail();
    await screen.findByRole('heading', { name: /Encoded PowerShell/ });
    const link = document.querySelector(`a[href="/agents/${incidentDetail.agent_id}"]`)!;
    expect(link).toHaveAccessibleName('WIN-HOST-01');
    expect(link).toHaveTextContent('WIN-HOST-01');
  });

  it('Resolve…: says exactly what happened when the status change fails after the decision', async () => {
    const { calls } = mockServer(
      routes([
        { method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } },
        { method: 'PATCH', path: `/incidents/${UUID}`, status: 409, body: apiError('conflict', 'status cannot change right now') },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'true_positive');
    await userEvent.type(within(dialog).getByLabelText(/Justification/), 'Confirmed');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('The decision was recorded, but the status was not changed');
    expect(alert).toHaveTextContent('status cannot change right now');
    // retrying only repeats the status change, the decision is not recorded twice
    await userEvent.click(within(dialog).getByRole('button', { name: 'Retry status change' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(2));
    expect(calls.filter((c) => c.method === 'POST' && c.path.endsWith('/decisions'))).toHaveLength(1);
  });

  it('Resolve…: does not touch the status when recording the decision fails', async () => {
    const { calls } = mockServer(
      routes([{ method: 'POST', path: `/incidents/${UUID}/decisions`, status: 422, body: apiError('validation_failed', 'note too long') }]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /Resolve…/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'benign');
    await userEvent.type(within(dialog).getByLabelText(/Justification/), 'x');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve' }));
    expect(await within(dialog).findByText(/Nothing was recorded/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false);
  });

  it('picking Resolved fixes the status: only compatible outcomes are offered and the status is what gets patched', async () => {
    const { calls } = mockServer(
      routes([
        { method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } },
        { method: 'PATCH', path: `/incidents/${UUID}`, body: { ...incidentDetail, status: 'resolved' } },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.selectOptions(await screen.findByLabelText('Status'), 'resolved');
    const dialog = await screen.findByRole('dialog');
    const outcome = within(dialog).getByLabelText(/Outcome/);
    expect(within(outcome).getAllByRole('option').map((o) => o.textContent)).toEqual(['True positive']);
    expect(within(dialog).getByText('Resolved')).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/Justification/), 'Confirmed and cleaned up');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Mark as Resolved' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1));
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual({ status: 'resolved', resolution: 'Confirmed and cleaned up' });
  });

  it('picking Closed offers benign and accepted risk, never true positive', async () => {
    mockServer(routes(), { role: 'analyst' });
    renderDetail();
    await userEvent.selectOptions(await screen.findByLabelText('Status'), 'closed');
    const dialog = await screen.findByRole('dialog');
    const labels = within(within(dialog).getByLabelText(/Outcome/)).getAllByRole('option').map((o) => o.textContent);
    expect(labels).toEqual(['Benign (expected activity)', 'Accepted risk']);
  });

  it('a resolved incident offers Reopen (after a confirmation) instead of Resolve… and Mark for review…', async () => {
    const { calls } = mockServer(
      routes([{ method: 'PATCH', path: `/incidents/${UUID}`, body: { ...incidentDetail, status: 'open' } }]).map((r) =>
        r.path === '/incidents/INC-000001' ? { ...r, body: { ...incidentDetail, status: 'resolved', resolution: 'Done' } } : r,
      ),
      { role: 'analyst' },
    );
    renderDetail();
    const reopen = await screen.findByRole('button', { name: 'Reopen' });
    expect(screen.queryByRole('button', { name: /Resolve…/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ark for review…/ })).not.toBeInTheDocument();
    await userEvent.click(reopen);
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false);
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Reopen' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true));
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual({ status: 'open' });
  });

  it('shows one timeline number: the grouped count in the tab and in the Summary link', async () => {
    const repeated = Array.from({ length: 55 }, (_, i) => ({
      id: 100 + i, incident_id: UUID, ts: `2026-12-17T10:${String(i).padStart(2, '0')}:00Z`, kind: 'detection',
      actor_type: 'system', actor_name: '', summary: 'Detection', data: {},
    }));
    const items = [...repeated, ...incidentTimeline.items];
    mockServer(routes().map((r) => (r.path === `/incidents/${UUID}/timeline` ? { ...r, body: page(items) } : r)), { role: 'viewer' });
    renderDetail();
    // 55 identical detections collapse into one entry: 1 + the 4 others
    expect(await screen.findByRole('tab', { name: 'Timeline (5)' })).toBeInTheDocument();
    expect(screen.queryByText(/Timeline \(59\)/)).not.toBeInTheDocument();
  });

  it('lists events and detections newest first, with the same time format', async () => {
    const ev = incidentEvents.items[0]!;
    const older = { ...ev, id: 'older-event', ts: '2026-12-17T08:00:00Z', data: { ...ev.data, message: 'Older event' }, message: 'Older event' };
    const newer = { ...ev, id: 'newer-event', ts: '2026-12-17T09:00:00Z', data: { ...ev.data, message: 'Newer event' }, message: 'Newer event' };
    mockServer(
      routes().map((r) => (r.path === `/incidents/${UUID}/events` ? { ...r, body: page([older, newer]) } : r)),
      { role: 'viewer' },
    );
    renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001?tab=evidence', routePath: '/incidents/:id' });
    const table = (await screen.findByText('Newer event')).closest('table')!;
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Newer event');
    expect(rows[2]).toHaveTextContent('Older event');
  });

  it('Mark for review…: says that nobody is notified, records the decision and leaves the status alone', async () => {
    const { calls } = mockServer(routes([{ method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } }]), { role: 'analyst' });
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: 'Mark for review…' }));
    const dialog = await screen.findByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Mark for review' });
    expect(submit).toBeDisabled();
    expect(dialog).toHaveTextContent('does not send a message to anybody');
    await userEvent.type(within(dialog).getByLabelText(/What should be checked/), 'Needs the DFIR team');
    await userEvent.click(submit);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ decision: 'escalate', note: 'Needs the DFIR team' });
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false);
  });

  it('picking a closing status opens the Resolve dialog with the matching outcome; nothing is patched', async () => {
    const { calls } = mockServer(routes(), { role: 'analyst' });
    renderDetail();
    await userEvent.selectOptions(await screen.findByLabelText('Status'), 'false_positive');
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByLabelText(/Outcome/)).toHaveValue('false_positive');
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false);
  });

  it('Open / Investigating / Contained still apply immediately; a 409 links the conflicting incident', async () => {
    const other = '01a2857f-0000-7000-8000-000000000042';
    const { calls } = mockServer(
      routes([
        {
          method: 'PATCH',
          path: `/incidents/${UUID}`,
          status: 409,
          body: apiError('live_incident_exists', 'another live incident already tracks the same detections; merge instead', { incident_id: other }),
        },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.selectOptions(await screen.findByLabelText('Status'), 'contained');
    const alert = await screen.findByText(/another live incident already tracks the same detections/);
    expect(alert.closest('[role="alert"]')).not.toBeNull();
    expect(screen.getByRole('link', { name: 'another live incident' })).toHaveAttribute('href', `/incidents/${other}`);
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual({ status: 'contained' });
  });

  it('Merge… opens a dialog and merges only after the confirmation', async () => {
    const other = { ...incidentList.items[0]!, id: '01a2857f-0000-7000-8000-000000000099', title: 'Other incident' };
    const { calls } = mockServer(
      routes([
        { path: '/incidents', body: page([other]) },
        { method: 'POST', path: `/incidents/${UUID}/merge`, body: { ...incidentDetail, id: other.id } },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    await userEvent.click(await screen.findByRole('button', { name: /^Merge…/ }));
    const dialog = await screen.findByRole('dialog');
    const select = within(dialog).getByLabelText('Target incident');
    await waitFor(() => expect(within(select).getAllByRole('option').length).toBeGreaterThan(1));
    await userEvent.selectOptions(select, other.id);
    await userEvent.click(within(dialog).getByRole('button', { name: /Merge…/ }));
    expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/merge'))).toBe(false);
    const confirm = (await screen.findAllByRole('dialog')).at(-1)!;
    await userEvent.click(within(confirm).getByRole('button', { name: 'Merge' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/merge'))).toBe(true));
    expect(calls.find((c) => c.path.endsWith('/merge'))!.body).toEqual({ into_id: other.id });
  });

  it('viewers get a read-only view (no status edits, comments, decisions, merge, analyze, propose)', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderDetail();
    await screen.findByRole('heading', { name: 'Encoded PowerShell command on WIN-HOST-01' });
    expect(screen.getByLabelText('Status')).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Edit details/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Add comment')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Resolve…/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ark for review…/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Merge/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Analyze/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Propose action/ })).not.toBeInTheDocument();
  });

  it('shows a merged incident as such and hides the merge control', async () => {
    mockServer(
      routes().map((r) =>
        r.path === '/incidents/INC-000001'
          ? { ...r, body: { ...incidentDetail, status: 'closed', resolution: 'Merged into INC-000003', closed_at: '2026-12-17T19:19:07Z' } }
          : r,
      ),
      { role: 'admin' },
    );
    renderDetail();
    expect(await screen.findByText(/Merged into INC-000003\. Its detections/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('fi-a comment')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: /Resolve…|Merge…|ark for review…/ })).not.toBeInTheDocument();
    const panels = screen.queryAllByRole('region');
    expect(panels.every((p) => !within(p).queryByText('Target incident'))).toBe(true);
    expect(screen.queryByLabelText('Target incident')).not.toBeInTheDocument();
  });
});

describe('IncidentPane', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('stays when a refresh fails', async () => {
    let status = 200;
    mockServer([{ path: `/incidents/${UUID}`, status: () => status, body: () => (status === 200 ? incidentDetail : apiError('internal_error', 'boom')) }]);
    const { qc } = renderPage(<IncidentPane id={UUID} />);
    expect(await screen.findByText(incidentDetail.ref)).toBeInTheDocument();
    status = 500;
    await refreshed(qc);
    expect(qc.getQueryState([`/incidents/${UUID}`, {}])?.status).toBe('error');
    expect(screen.getByText(incidentDetail.ref)).toBeInTheDocument();
  });
});
