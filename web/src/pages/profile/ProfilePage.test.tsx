import { beforeEach, describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import ProfilePage from './ProfilePage';

beforeEach(() => localStorage.clear());

describe('Profile', () => {
  it('is a reading page and can bring the explanations back', async () => {
    mockServer(
      [
        { path: '/auth/sessions', body: { items: [], total: 0, limit: 50, offset: 0 } },
        { path: '/auth/tokens', body: { items: [], total: 0, limit: 50, offset: 0 } },
      ],
      { role: 'viewer' },
    );
    localStorage.setItem('ilios.guide.page-incidents', 'dismissed');
    const { container } = renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByRole('heading', { name: 'Profile & security' })).toBeInTheDocument();
    expect(container.querySelector('.page-reading')).not.toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Show the explanations again' }));
    expect(localStorage.getItem('ilios.guide.page-incidents')).toBeNull();
    expect(await screen.findByText('Explanations will be shown again')).toBeInTheDocument();
  });
});

describe('MFA setup', () => {
  it('shows a QR code drawn in the browser, and keeps the secret as text', async () => {
    const empty = { items: [], total: 0, limit: 50, offset: 0 };
    mockServer(
      [
        { path: '/auth/sessions', body: empty },
        { path: '/auth/tokens', body: empty },
        { method: 'POST', path: '/auth/mfa/setup', body: { secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/ILIOS:tester?secret=JBSWY3DPEHPK3PXP&issuer=ILIOS&algorithm=SHA1&digits=6&period=30' } },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Set up two-factor authentication' }));
    const qr = await screen.findByRole('img', { name: 'QR code for your authenticator app' });
    expect(qr.querySelector('path')?.getAttribute('d')?.length).toBeGreaterThan(1000);
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
  });
});

import { profileLead } from './ProfilePage';

describe('profileLead', () => {
  it.each([
    [{ username: 'ann', display_name: 'Ann', role: 'admin', mfa_enabled: true }, 'You are signed in as Ann (ann), role admin. Two-step sign-in is on for your account.'],
    [{ username: 'ann', display_name: '', role: 'admin', mfa_enabled: false }, 'You are signed in as ann, role admin. Two-step sign-in is off for your account: turn it on below, because administrators can approve actions.'],
    [{ username: 'bob', display_name: null, role: 'viewer', mfa_enabled: false }, 'You are signed in as bob, role viewer. Two-step sign-in is off for your account; you can turn it on below.'],
  ])('%j', (u, text) => expect(profileLead(u)).toBe(text));
  it('without a user', () => expect(profileLead(null)).toBe('You are not signed in.'));
});
