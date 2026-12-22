import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Role } from '../../api/types';
import { incidentDetail, incidentDetections, incidentEvents, incidentTimeline, page } from '../../test/fixtures/incidents';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import IncidentDetailPage from './IncidentDetailPage';

const UUID = incidentDetail.id;

function open(role: Role) {
  const server = mockServer(
    [
      { path: '/incidents/INC-000001', body: incidentDetail },
      { path: `/incidents/${UUID}/timeline`, body: incidentTimeline },
      { path: `/incidents/${UUID}/events`, body: incidentEvents },
      { path: `/incidents/${UUID}/detections`, body: incidentDetections },
      { path: `/incidents/${UUID}/analyses`, body: [] },
      { path: `/incidents/${UUID}/remediations`, body: page([]) },
      { path: '/rules/windows-powershell-encoded', body: { ...fx.ruleBuiltin, definition: { false_positives: ['Software deployment tools that encode their scripts'] } } },
      { method: 'POST', path: '/suppressions', status: 201, body: { id: 's1' } },
      { method: 'POST', path: `/incidents/${UUID}/decisions`, status: 201, body: { id: 9 } },
      { method: 'PATCH', path: `/incidents/${UUID}`, body: { ...incidentDetail, status: 'false_positive' } },
    ],
    { role },
  );
  renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001', routePath: '/incidents/:id' });
  return server;
}

describe('Don’t alert again', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is prefilled from the evidence, previews what is hidden and creates a suppression', async () => {
    const { calls } = open('operator');
    await userEvent.click(await screen.findByRole('button', { name: 'Don’t alert again…' }));
    const dialog = await screen.findByRole('dialog');
    const preview = await within(dialog).findByTestId('quiet-preview');
    expect(preview).toHaveTextContent(/PowerShell with encoded command.+powershell\.exe on the computer win-e2e/);
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'This computer' }));
    expect(preview).toHaveTextContent(/on any computer/);
    await userEvent.selectOptions(within(dialog).getByLabelText('How long'), 'Forever');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Stop alerting' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/suppressions')).toBe(true));
    expect(calls.find((c) => c.path === '/suppressions')!.body).toMatchObject({
      rule_id: 'windows-powershell-encoded',
      agent_id: null,
      conditions: { 'process.exe': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' },
      expires_at: null,
    });
  });

  it('cannot be saved with nothing ticked', async () => {
    open('operator');
    await userEvent.click(await screen.findByRole('button', { name: 'Don’t alert again…' }));
    const dialog = await screen.findByRole('dialog');
    for (const name of ['This program', 'This computer', 'This rule']) await userEvent.click(await within(dialog).findByRole('checkbox', { name }));
    expect(within(dialog).getByRole('button', { name: 'Stop alerting' })).toBeDisabled();
  });

  it('is offered after "False positive"', async () => {
    const { calls } = open('operator');
    await userEvent.click(await screen.findByRole('button', { name: 'Resolve…' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('ILIOS was wrong: what it reported did not happen.');
    await userEvent.selectOptions(within(dialog).getByLabelText(/Outcome/), 'false_positive');
    await userEvent.type(within(dialog).getByLabelText(/Justification/), 'our script');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve' }));
    expect(await screen.findByRole('dialog', { name: 'Don’t alert me about this again' })).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: 'Not now' }));
    expect(calls.some((c) => c.path === '/suppressions')).toBe(false);
  });

  it('tells an analyst who can do it', async () => {
    open('analyst');
    await userEvent.click(await screen.findByRole('button', { name: 'Don’t alert again…' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('A user with the role Operator or Administrator can do it: give them the number of this incident, INC-000001.');
    expect(within(dialog).queryByRole('button', { name: 'Stop alerting' })).not.toBeInTheDocument();
  });

  it('answers three plain questions from the rule', async () => {
    open('viewer');
    expect(await screen.findByText('Software deployment tools that encode their scripts')).toBeInTheDocument();
    for (const t of ['What this means', 'Is it probably harmless?', 'Do this first']) expect(screen.getByText(t)).toBeInTheDocument();
    expect(screen.getByText(/Decode the Base64/)).toBeInTheDocument();
  });
});
