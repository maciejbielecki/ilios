import { describe, expect, it, vi } from 'vitest';
import { installLayout } from '../../test/layout';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import AuditPage from './AuditPage';

const e = (id: number, o: Record<string, unknown>) => ({
  id, ts: '2026-12-17T10:00:00Z', actor_type: 'user', actor_id: 'u1', actor_name: 'admin', action: 'settings.update', target_type: null, target_id: null, outcome: 'success', ip: '10.0.0.1', details: {}, hash: 'h', prev_hash: 'p', ...o,
});
const items = [
  e(3, { action: 'notification.channel.update', details: { name: 'ops-mail' } }),
  e(2, { action: 'auth.login', outcome: 'failure', actor_name: 'eve' }),
  e(1, { action: 'rule.create', actor_name: 'ana' }),
];

describe('Audit log', () => {
  it('opens with a sentence, shows each row as a sentence and keeps the raw id small and the details closed', async () => {
    mockServer([{ path: '/audit', body: { items, total: 3, limit: 100, offset: 0 } }]);
    renderPage(<AuditPage />, { url: '/audit' });
    expect(await screen.findByText((_, el) => el?.classList.contains('summary-text') === true && /2 changes in the last 7 days by 2 people; 1 failed sign-in\./.test(el.textContent ?? ''))).toBeInTheDocument();
    expect(screen.getAllByText(/admin changed the notification channel 'ops-mail'/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/eve could not sign in/).length).toBeGreaterThan(0);
    expect(screen.getAllByText('notification.channel.update').length).toBeGreaterThan(0);
    expect(screen.getByRole('heading', { name: 'What the audit log is' })).toBeInTheDocument();
    await userEvent.click(screen.getAllByText(/admin changed the notification channel/)[0] as HTMLElement);
    const dlg = await screen.findByRole('dialog');
    expect(within(dlg).getByRole('button', { name: 'More details' })).toHaveAttribute('aria-expanded', 'false');
    expect(within(dlg).getByText(/^17 Dec 2026, \d\d:\d\d:00$/)).toBeInTheDocument();
    await userEvent.click(within(dlg).getByRole('button', { name: 'More details' }));
    expect(within(dlg).getByRole('button', { name: 'Raw details' })).toHaveAttribute('aria-expanded', 'false');
    expect(within(dlg).getByRole('button', { name: 'Hash chain' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('starts with a capitalised sentence, before the guide', async () => {
    mockServer([{ path: '/audit', body: { items, total: 3, limit: 100, offset: 0 } }]);
    renderPage(<AuditPage />, { url: '/audit' });
    const sum = await screen.findByText((_, el) => el?.classList.contains('summary-text') === true);
    expect(sum.textContent).toMatch(/^(Needs attention: )?2 changes/);
    const guide = screen.getByRole('heading', { name: 'What the audit log is' });
    expect(sum.compareDocumentPosition(guide) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('keeps the detail pane on screen from 2200px of page width', async () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: true, media: q, addEventListener: () => {}, removeEventListener: () => {} }));
    const layout = installLayout(2400);
    try {
      mockServer([{ path: '/audit', body: { items, total: 3, limit: 100, offset: 0 } }]);
      renderPage(<AuditPage />, { url: '/audit' });
      const pane = await screen.findByRole('complementary');
      expect(within(pane).getByText('Select an entry to see it here.')).toBeInTheDocument();
    } finally {
      layout.restore();
    }
  });

  it('chooses its columns from the width of the list, not the screen', async () => {
    const layout = installLayout(1000);
    try {
      mockServer([{ path: '/audit', body: { items, total: 3, limit: 100, offset: 0 } }]);
      renderPage(<AuditPage />, { url: '/audit' });
      await screen.findByRole('table');
      const heads = () => screen.getAllByRole('columnheader').map((h) => h.textContent);
      expect(heads()).toEqual(['When', 'What happened', 'Outcome']);
      layout.setWidth(1200);
      expect(heads()).toEqual(['When', 'What happened', 'Outcome', 'IP', 'Who']);
      layout.setWidth(1550);
      expect(heads()).toEqual(['When', 'What happened', 'Outcome', 'IP', 'Who', 'Target', 'Action id']);
      layout.setWidth(1900);
      expect(heads()).toContain('#');
      layout.setWidth(400);
      expect(heads()).toEqual(['When', 'What happened']);
    } finally {
      layout.restore();
    }
  });

  it.each([
    ['truncated', 'The newest entries are missing.'],
    ['invalid_mark', 'mark of the newest entry is damaged'],
  ])('says what is wrong when the end of the log is %s', async (tail, text) => {
    mockServer([
      { path: '/audit', body: { items, total: 3, limit: 100, offset: 0 } },
      { path: '/audit/verify', body: { ok: false, entries: 3, tail } },
    ]);
    renderPage(<AuditPage />, { url: '/audit' });
    await screen.findByRole('table');
    await userEvent.click(screen.getByRole('button', { name: /verify/i }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(text);
    expect(alert).not.toHaveTextContent('unknown');
  });
});
