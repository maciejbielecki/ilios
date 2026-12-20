import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PageGuide, PageGuideTrigger, resetPageGuides, usePageGuide } from './PageGuide';

beforeEach(() => {
  localStorage.clear();
  act(() => resetPageGuides());
});
afterEach(() => localStorage.clear());

function Page({ id = 'incidents' }: { id?: string }) {
  return (
    <main tabIndex={-1}>
      <PageGuideTrigger id={id} />
      <PageGuide id={id} title="How incidents work" steps={[{ title: 'Rules raise alerts', text: 'one per match' }, { title: 'Alerts are grouped' }]}>
        <p>Incidents are what you work on.</p>
      </PageGuide>
    </main>
  );
}

describe('PageGuide', () => {
  it('is expanded on the first visit, with its text and steps', () => {
    render(<Page />);
    expect(screen.getByRole('region', { name: 'How incidents work' })).toBeInTheDocument();
    expect(screen.getByText('Incidents are what you work on.')).toBeInTheDocument();
    expect(screen.getByText('Rules raise alerts')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'How this works' })).toHaveAttribute('aria-expanded', 'true');
  });

  it('"Got it" collapses it, remembers that, and moves the focus to the trigger', async () => {
    const user = userEvent.setup();
    render(<Page />);
    await user.click(screen.getByRole('button', { name: 'Got it' }));
    expect(screen.queryByRole('region', { name: 'How incidents work' })).toBeNull();
    expect(localStorage.getItem('ilios.guide.incidents')).toBe('dismissed');
    await Promise.resolve();
    expect(screen.getByRole('button', { name: 'How this works' })).toHaveFocus();
    expect(screen.getByRole('button', { name: 'How this works' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('stays collapsed on the next visit', () => {
    localStorage.setItem('ilios.guide.incidents', 'dismissed');
    render(<Page />);
    expect(screen.queryByRole('region', { name: 'How incidents work' })).toBeNull();
  });

  it('the trigger opens it again for this visit only, and closes it (remembered)', async () => {
    const user = userEvent.setup();
    localStorage.setItem('ilios.guide.incidents', 'dismissed');
    const first = render(<Page />);
    await user.click(screen.getByRole('button', { name: 'How this works' }));
    expect(screen.getByRole('region', { name: 'How incidents work' })).toBeInTheDocument();
    expect(localStorage.getItem('ilios.guide.incidents')).toBe('dismissed'); // not persisted as "open"
    await user.click(screen.getByRole('button', { name: 'How this works' }));
    expect(screen.queryByRole('region', { name: 'How incidents work' })).toBeNull();
    first.unmount();
  });

  it('keeps the block and the trigger in step through usePageGuide', async () => {
    const user = userEvent.setup();
    function Probe() {
      const g = usePageGuide('x');
      return <button type="button" onClick={g.dismiss}>{g.expanded ? 'open' : 'closed'}</button>;
    }
    render(<><Probe /><PageGuideTrigger id="x" /></>);
    expect(screen.getByRole('button', { name: 'open' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'open' }));
    expect(screen.getByRole('button', { name: 'closed' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'How this works' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('guides are independent per id', async () => {
    const user = userEvent.setup();
    render(<><Page id="a" /><Page id="b" /></>);
    await user.click(screen.getAllByRole('button', { name: 'Got it' })[0]!);
    expect(localStorage.getItem('ilios.guide.a')).toBe('dismissed');
    expect(localStorage.getItem('ilios.guide.b')).toBeNull();
    expect(screen.getAllByRole('region')).toHaveLength(1);
  });

  it('resetPageGuides expands everything again and clears only guide keys', () => {
    localStorage.setItem('ilios.guide.a', 'dismissed');
    localStorage.setItem('ilios.guide.b', 'dismissed');
    localStorage.setItem('ilios.theme', 'dark');
    render(<Page id="a" />);
    expect(screen.queryByRole('region')).toBeNull();
    act(() => resetPageGuides());
    expect(screen.getByRole('region', { name: 'How incidents work' })).toBeInTheDocument();
    expect(localStorage.getItem('ilios.guide.b')).toBeNull();
    expect(localStorage.getItem('ilios.theme')).toBe('dark');
  });

  it('follows another tab (storage event)', () => {
    render(<Page />);
    localStorage.setItem('ilios.guide.incidents', 'dismissed');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: 'ilios.guide.incidents', newValue: 'dismissed' }));
    });
    expect(screen.queryByRole('region')).toBeNull();
  });
});

describe('PageGuide on a small screen', () => {
  function small(matches: boolean) {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: matches && q === '(max-width: 599px)', media: q, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {} }));
  }
  afterEach(() => vi.unstubAllGlobals());

  function Guide() {
    return (
      <PageGuide id="g" title="How it works" steps={[{ title: 'Step one' }, { title: 'Step two' }]}>
        <p>First paragraph.</p>
        <p>Second paragraph.</p>
        <div data-testid="picture">picture</div>
      </PageGuide>
    );
  }

  it('shows only the first paragraph and "Show more", with "Got it" present', async () => {
    small(true);
    const user = userEvent.setup();
    render(<Guide />);
    expect(screen.getByText('First paragraph.')).toBeInTheDocument();
    expect(screen.queryByText('Second paragraph.')).toBeNull();
    expect(screen.queryByTestId('picture')).toBeNull();
    expect(screen.queryByText('Step one')).toBeNull();
    expect(screen.getByRole('button', { name: 'Got it' })).toBeInTheDocument();
    const more = screen.getByRole('button', { name: 'Show more' });
    expect(more).toHaveAttribute('aria-expanded', 'false');
    await user.click(more);
    expect(screen.getByText('Second paragraph.')).toBeInTheDocument();
    expect(screen.getByTestId('picture')).toBeInTheDocument();
    expect(screen.getByText('Step two')).toBeInTheDocument();
    const less = screen.getByRole('button', { name: 'Show less' });
    expect(less).toHaveAttribute('aria-expanded', 'true');
    expect(less.getAttribute('aria-controls')).toBe(screen.getByText('Second paragraph.').parentElement!.id);
    await user.click(less);
    expect(screen.queryByText('Second paragraph.')).toBeNull();
  });

  it('has no "Show more" when there is nothing more to show', () => {
    small(true);
    render(<PageGuide id="g2" title="Short"><p>Only this.</p></PageGuide>);
    expect(screen.queryByRole('button', { name: /Show/ })).toBeNull();
  });

  it('shows everything on a wider screen', () => {
    small(false);
    render(<Guide />);
    expect(screen.getByText('Second paragraph.')).toBeInTheDocument();
    expect(screen.getByText('Step one')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });
});
