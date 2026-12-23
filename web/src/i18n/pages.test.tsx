// A few pages opened in Polish: the texts of the shell, a list, a form and an error arrive translated.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import channelKinds from '../test/fixtures/integrations/channel-kinds.json';
import channels from '../test/fixtures/integrations/channels.json';
import policies from '../test/fixtures/integrations/policies.json';
import { inPolish } from '../test/polish';

await inPolish();
const { apiError, mockServer, renderPage } = await import('../test/harness');
const { AppShell } = await import('../layout/AppShell');
const { incidentList, incidentStats, page } = await import('../test/fixtures/incidents');
const { settingsPayload } = await import('../test/fixtures/settings');
const { lowDisk, systemStatus } = await import('../test/fixtures/status');

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe('the console in Polish', () => {
  it('menu and page frame', async () => {
    mockServer([{ path: '/remediations', body: page([]) }]);
    renderPage(<AppShell />, { url: '/' });
    const menu = within(await screen.findByRole('complementary', { name: 'Menu główne', hidden: true }));
    for (const name of ['Przegląd', 'Incydenty', 'Agenty', 'Powiadomienia']) expect(menu.getByRole('link', { name })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Wyloguj się' })).toBeInTheDocument();
  });

  it('incidents: heading, filters and the words for states; titles of incidents stay as they are', async () => {
    mockServer([
      { path: '/incidents', body: incidentList },
      { path: '/incidents/stats', body: incidentStats },
    ]);
    const { default: IncidentsPage } = await import('../pages/incidents/IncidentsPage');
    renderPage(<IncidentsPage />, { url: '/incidents' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Incydenty' })).toBeInTheDocument();
    expect((await screen.findAllByText(incidentList.items[0]!.title))[0]).toBeInTheDocument();
    expect(screen.queryByText(/\b(Severity|Open|Assignee)\b/)).not.toBeInTheDocument();
  });

  it('settings: names from the ids of the server, and the state of ILIOS with the sentences of the server', async () => {
    mockServer([
      { path: '/settings', body: settingsPayload },
      { path: '/system/status', body: systemStatus({ disk: lowDisk }) },
    ]);
    const { default: SettingsPage } = await import('../pages/settings/SettingsPage');
    const { router } = renderPage(<SettingsPage />, { url: '/settings?tab=status' });
    expect(await screen.findByText('Na dysku z katalogiem danych zostało tylko 1.2 GB wolnego miejsca.')).toBeInTheDocument();
    expect(screen.getByText('Baza danych odpowiada.')).toBeInTheDocument();
    await router.navigate('/settings?tab=general');
    expect(await screen.findByLabelText(/^Przechowuj zdarzenia przez/)).toBeInTheDocument();
    expect(screen.getAllByText('(puste)').length).toBeGreaterThan(0);
  });

  it('notifications: the sentence, and a refusal of the server in Polish', async () => {
    mockServer([
      { path: '/notifications/channel-kinds', body: channelKinds },
      { path: '/notifications/channels', body: channels },
      { path: '/notifications/policies', body: policies },
      { path: '/notifications/deliveries', body: page([]) },
      { path: '/systems', body: page([]) },
      { method: 'POST', path: '/notifications/policies', status: 403, body: apiError('forbidden', 'missing permission integrations:write') },
    ]);
    const { default: IntegrationsPage } = await import('../pages/integrations/IntegrationsPage');
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    expect(await screen.findByText(/Zasada „e2e all incidents” wysyła do „e2e webhook” 7 rodzajów powiadomień/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Nowa zasada/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/^Nazwa/), 'p');
    await userEvent.click(within(dialog).getByRole('checkbox', { name: /e2e webhook/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Zapisz' }));
    expect(await screen.findByText(/integrations:write/)).toHaveTextContent(/brak uprawnienia/i);
  });
});
