import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes, useLocation } from 'react-router';
import { fx } from '../../test/fixtures/events';
import { mockServer, renderPage } from '../../test/harness';
import RuleEditorPage from '../rules/RuleEditorPage';
import { EventDrawer } from './EventDrawer';

function Probe() {
  const l = useLocation();
  return <output data-testid="loc">{`${l.pathname}${l.search}`}</output>;
}

function Host() {
  return (
    <>
      <Probe />
      <EventDrawer open onOpenChange={() => {}} eventId={fx.eventProcess.id} ts={fx.eventProcess.ts} />
    </>
  );
}

const routes = [
  { path: `/events/${fx.eventProcess.id}`, body: fx.eventProcess },
  { path: '/agents', body: { items: [], total: 0, limit: 500, offset: 0 } },
  { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
  { method: 'POST', path: '/rules/validate', body: { valid: true, rule: { id: 'x' }, errors: [] } },
];

describe('Event drawer', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('uses the human message as the title and shows the action as a badge', async () => {
    mockServer(routes);
    renderPage(<Host />, { url: '/x' });
    const title = await screen.findByRole('heading', { name: /powershell\.exe started by winword\.exe/ });
    expect(within(title).getByText('process_start')).toBeInTheDocument();
    // the headline is not repeated in the body
    expect(screen.getAllByText('powershell.exe started by winword.exe')).toHaveLength(1);
  });

  it('falls back to the humanized action when the event has no message', async () => {
    mockServer([{ path: `/events/${fx.eventMinimal.id}`, body: fx.eventMinimal }]);
    renderPage(<EventDrawer open onOpenChange={() => {}} eventId={fx.eventMinimal.id} />, { url: '/x' });
    const title = await screen.findByRole('heading', { name: /Agent stop/ });
    expect(within(title).getByText('agent_stop')).toBeInTheDocument();
  });

  it('labels the outcome chip and omits it when the outcome is unknown', async () => {
    const withOutcome = { ...fx.eventProcess, outcome: 'failure' };
    mockServer([{ path: `/events/${fx.eventProcess.id}`, body: withOutcome }]);
    const first = renderPage(<Host />, { url: '/x' });
    const chip = await screen.findByText('Outcome: failure');
    expect(chip.closest('[title]')).toHaveAttribute('title', 'Outcome of the action: failure');
    first.unmount();
    mockServer([{ path: `/events/${fx.eventProcess.id}`, body: { ...fx.eventProcess, outcome: 'unknown' } }]);
    renderPage(<Host />, { url: '/x' });
    await screen.findByRole('heading', { name: /powershell\.exe started/ });
    expect(screen.queryByText(/Outcome:/)).not.toBeInTheDocument();
    expect(screen.queryByText('unknown')).not.toBeInTheDocument();
  });

  it('offers "Create rule from this event" to users who can write rules', async () => {
    mockServer(routes);
    renderPage(<Host />, { url: '/x' });
    expect(await screen.findByRole('button', { name: 'Create rule from this event' })).toBeInTheDocument();
  });

  it('hides the button from users without rules:write', async () => {
    mockServer(routes, { role: 'analyst' });
    renderPage(<Host />, { url: '/x' });
    await screen.findByRole('heading', { name: /powershell\.exe started/ });
    expect(screen.queryByRole('button', { name: 'Create rule from this event' })).not.toBeInTheDocument();
  });

  it('opens the rule editor with a rule drafted from the event', async () => {
    mockServer(routes);
    renderPage(
      <Routes>
        <Route path="/x" element={<Host />} />
        <Route path="/rules/new" element={<><Probe /><RuleEditorPage /></>} />
      </Routes>,
      { url: '/x' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Create rule from this event' }));
    expect(await screen.findByTestId('loc')).toHaveTextContent(`/rules/new?event=${fx.eventProcess.id}`);
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    expect(editor.value).toContain('# Drafted from an event. Adjust it');
    expect(editor.value).toContain('process.name|basename: powershell.exe');
    expect(editor.value).not.toContain('4812');
  });

  it('wraps the executable at path separators instead of splitting words', async () => {
    mockServer(routes);
    renderPage(<Host />, { url: '/x' });
    const exe = await screen.findByText(/WindowsPowerShell/);
    expect(exe).toHaveClass('ev-wrap');
    expect(exe).not.toHaveClass('break');
    expect(exe.querySelectorAll('wbr').length).toBeGreaterThan(3);
    expect(exe.textContent).toBe('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  });

  it('caps a very long command line at about 12 lines with Show all / Show less', async () => {
    const long = `powershell.exe ${'-EncodedCommand AAAA '.repeat(400)}`;
    const ev = { ...fx.eventProcess, process: { ...fx.eventProcess.process, cmdline: long } };
    mockServer([{ path: `/events/${ev.id}`, body: ev }]);
    renderPage(<EventDrawer open onOpenChange={() => {}} eventId={ev.id} />, { url: '/x' });
    const more = await screen.findByRole('button', { name: 'Show all' });
    const pre = () => document.querySelector('.ev-command pre') as HTMLElement;
    expect(pre().style.maxHeight).toBe('calc(18em + 22px)');
    await userEvent.click(more);
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');
    expect(pre().style.maxHeight).toBe('70vh');
    // the block always holds the whole command line (what the copy button copies)
    expect(pre().textContent).toBe(long);
    await userEvent.click(screen.getByRole('button', { name: 'Show less' }));
    expect(pre().style.maxHeight).toBe('calc(18em + 22px)');
  });

  it('shows a short command line without a toggle', async () => {
    mockServer(routes);
    renderPage(<Host />, { url: '/x' });
    await screen.findByText(/WindowsPowerShell/);
    expect(screen.queryByRole('button', { name: 'Show all' })).not.toBeInTheDocument();
  });

  it('offers to stop the process of a stored event', async () => {
    const ev = { ...fx.eventProcess, process: { ...fx.eventProcess.process, start_time: '2026-12-17T10:15:00Z' } };
    mockServer([{ path: `/events/${ev.id}`, body: ev }]);
    renderPage(<EventDrawer open onOpenChange={() => {}} eventId={ev.id} />, { url: '/x' });
    expect(await screen.findByRole('button', { name: 'Stop this process' })).toBeInTheDocument();
  });

  it('does not offer to stop a process that has ended', async () => {
    const ev = { ...fx.eventProcess, action: 'process_stop', process: { ...fx.eventProcess.process, start_time: '2026-12-17T10:15:00Z' } };
    mockServer([{ path: `/events/${ev.id}`, body: ev }]);
    renderPage(<EventDrawer open onOpenChange={() => {}} eventId={ev.id} />, { url: '/x' });
    expect(await screen.findByText('process_stop')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Stop this process' })).not.toBeInTheDocument();
  });
});
