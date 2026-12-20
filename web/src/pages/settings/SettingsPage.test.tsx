import { beforeEach, describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { settingsPayload } from '../../test/fixtures/settings';
import { page, remCatalog, remPolicies } from '../../test/fixtures/incidents';
import SettingsPage from './SettingsPage';

function routes(): MockRoute[] {
  return [
    { path: '/settings', body: settingsPayload },
    { path: '/remediation/catalog', body: remCatalog },
    { path: '/remediation/policies', body: remPolicies },
    { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } },
    { path: '/remediations', body: page([]) },
  ];
}
beforeEach(() => localStorage.clear());

describe('Settings as a reading page', () => {
  it('centres the column, puts the explanation of the section in the aside and opens each section with its state in words', async () => {
    mockServer(routes(), { role: 'admin' });
    const { container } = renderPage(<SettingsPage />, { url: '/settings' });
    await screen.findByRole('heading', { name: /^Retention/ });
    expect(container.querySelector('.page-reading.has-aside')).not.toBeNull();
    const aside = screen.getByRole('complementary', { name: 'About this setting' });
    expect(aside).toHaveTextContent('What it controls');
    expect(aside).toHaveTextContent('Safe default');
    const retention = screen.getByRole('heading', { name: /^Retention/ }).closest('section')!;
    expect(retention).toHaveTextContent('Events are kept for 30 days and metrics for 14 days; older data is deleted automatically.');
    expect(within(screen.getByRole('heading', { name: /^Sign-in/ }).closest('section')!).getByText('Two-step sign-in (MFA) is optional, also for administrators.')).toBeInTheDocument();
  });

  it('focusing a field of a section shows that section in the aside', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<SettingsPage />, { url: '/settings' });
    await userEvent.click(await screen.findByLabelText('Keep events for'));
    expect(screen.getByRole('complementary', { name: 'About this setting' })).toHaveTextContent('About: Retention');
  });

  it('the guide is expanded on the first visit', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<SettingsPage />, { url: '/settings' });
    expect(await screen.findByRole('region', { name: 'How settings work' })).toBeInTheDocument();
  });

  it('the remediation tab starts with a picture of what happens to a proposal, kill process first', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<SettingsPage />, { url: '/settings?tab=remediation' });
    const picture = await screen.findByRole('list', { name: /What happens to a proposal of/ });
    expect(picture).toBeInTheDocument();
    expect(screen.getByText('Carried out by')).toBeInTheDocument();
    expect(screen.getByRole('complementary', { name: 'About this setting' })).toHaveTextContent('About: Remediation');
    const pick = screen.getByLabelText('Show what happens to');
    expect(pick).toBeInTheDocument();
  });
});

describe('Settings: what will be true after saving', () => {
  it('shows the sentence for the saved state and, while editing, how it will read after saving', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<SettingsPage />, { url: '/settings' });
    const field = await screen.findByLabelText('Keep events for');
    const section = screen.getByRole('heading', { name: /^Retention/ }).closest('section')!;
    expect(section).not.toHaveTextContent('After saving');
    await userEvent.clear(field);
    await userEvent.type(field, '45');
    expect(section).toHaveTextContent('Events are kept for 30 days and metrics for 14 days');
    expect(section).toHaveTextContent('After saving: Events are kept for 45 days and metrics for 14 days');
    // putting the old value back removes the line
    await userEvent.clear(field);
    await userEvent.type(field, '30');
    expect(section).not.toHaveTextContent('After saving');
  });

  it('wording in the remediation picture is plain: no permission names, a risk level is not a problem', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<SettingsPage />, { url: '/settings?tab=remediation' });
    const picture = await screen.findByRole('list', { name: /What happens to a proposal of/ });
    expect(picture).not.toHaveTextContent('remediation:approve');
    expect(picture).toHaveTextContent('An administrator');
    expect(picture).not.toHaveTextContent(/State: Needs attention/);
  });
});
