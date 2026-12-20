import { render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { installLayout } from '../test/layout';
import { Lifecycle, type LifecycleStep } from './Lifecycle';

let layout: ReturnType<typeof installLayout>;
beforeEach(() => {
  layout = installLayout(1000);
});
afterEach(() => layout.restore());

const STEPS: LifecycleStep[] = [
  { id: 'a', label: 'Detected', state: 'done', caption: 'rule R-17 · 09:12' },
  { id: 'b', label: 'Triage', state: 'current', caption: 'unassigned', next: <button type="button">Assign to me</button> },
  { id: 'c', label: 'Contain', state: 'upcoming' },
  { id: 'd', label: 'Notify', state: 'skipped' },
  { id: 'e', label: 'Verify', state: 'failed' },
];

describe('Lifecycle', () => {
  it('is an ordered list, one item per step, with the current step marked', () => {
    render(<Lifecycle label="Incident progress" steps={STEPS} />);
    const list = screen.getByRole('list', { name: 'Incident progress' });
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(5);
    expect(items[1]).toHaveAttribute('aria-current', 'step');
    expect(items.filter((i) => i.hasAttribute('aria-current'))).toHaveLength(1);
  });

  it('says every state in words, so colour and glyphs are never the only cue', () => {
    render(<Lifecycle label="x" steps={STEPS} />);
    const text = (i: number) => screen.getAllByRole('listitem')[i]!.textContent;
    expect(text(0)).toContain('Done.');
    expect(text(1)).toContain('Current step.');
    expect(text(2)).toContain('Upcoming.');
    expect(text(3)).toContain('Skipped.');
    expect(text(4)).toContain('Failed.');
    expect(text(0)).toContain('rule R-17 · 09:12');
  });

  it('shows the next-step slot under the row while horizontal', () => {
    const { container } = render(<Lifecycle label="x" steps={STEPS} />);
    const next = screen.getByRole('group', { name: 'What to do now: Triage' });
    expect(within(next).getByRole('button', { name: 'Assign to me' })).toBeInTheDocument();
    expect(container.querySelector('.lc')).not.toHaveClass('is-vertical');
    expect(container.querySelector('.lc-next-inline')).toBeNull();
  });

  it('goes vertical in a narrow container and puts the next-step slot inside the step', () => {
    const { container } = render(<Lifecycle label="x" steps={STEPS} />);
    layout.setWidth(400); // 5 steps need 660
    expect(container.querySelector('.lc')).toHaveClass('is-vertical');
    const inline = container.querySelector('.lc-next-inline')!;
    expect(inline.closest('li')).toBe(screen.getAllByRole('listitem')[1]);
    expect(within(inline as HTMLElement).getByRole('button', { name: 'Assign to me' })).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: /What to do now/ })).toBeNull();
    layout.setWidth(900);
    expect(container.querySelector('.lc')).not.toHaveClass('is-vertical');
  });

  it('shows `next` for a failed step as well, and not for upcoming or done ones', () => {
    const steps: LifecycleStep[] = [
      { id: 'a', label: 'Enrolled', state: 'done', next: 'never shown' },
      { id: 'b', label: 'Certificate', state: 'failed', next: 'Fix the clock' },
      { id: 'c', label: 'Live', state: 'upcoming', next: 'not yet' },
    ];
    const { container } = render(<Lifecycle label="x" steps={steps} />);
    expect(screen.getByRole('group', { name: 'What to do now: Certificate' })).toHaveTextContent('Fix the clock');
    expect(container.querySelector('.lc-next')).toHaveClass('is-failed');
    expect(screen.queryByText('never shown')).toBeNull();
    expect(screen.queryByText('not yet')).toBeNull();
  });

  it('renders no next block when the current step has none', () => {
    render(<Lifecycle label="x" steps={[{ id: 'a', label: 'A', state: 'current' }]} />);
    expect(screen.queryByRole('group')).toBeNull();
  });

  it('gives the vertical `next` block of a failed step the failed (error) modifier, like the horizontal one', () => {
    const steps: LifecycleStep[] = [
      { id: 'a', label: 'Enrolled', state: 'done' },
      { id: 'b', label: 'Certificate', state: 'failed', next: 'Fix the clock' },
      { id: 'c', label: 'Live', state: 'upcoming' },
    ];
    const { container } = render(<Lifecycle label="x" steps={steps} />);
    layout.setWidth(300); // 3 steps need 396
    const inline = container.querySelector('.lc-next-inline')!;
    expect(inline).toHaveClass('lc-next', 'is-failed');
    layout.setWidth(900);
    expect(container.querySelector('.lc-next')).toHaveClass('is-failed');
  });

  it('does not give the vertical block of a current step the failed modifier', () => {
    const { container } = render(<Lifecycle label="x" steps={STEPS} />);
    layout.setWidth(400);
    expect(container.querySelector('.lc-next-inline')).not.toHaveClass('is-failed');
  });

  it('tells the stylesheet where the caret goes: step index and step count of the strip', () => {
    const { container } = render(<Lifecycle label="x" steps={STEPS} />);
    const strip = container.querySelector('.lc-strip') as HTMLElement;
    expect(strip.style.getPropertyValue('--lc-n')).toBe('5');
    expect(strip.style.getPropertyValue('--lc-i')).toBe('1'); // "Triage" is the second step
    expect(strip.querySelector(':scope > .lc-next')).not.toBeNull(); // the caret is drawn by this block
  });

  it('points at the failed step when that carries the `next`', () => {
    const steps: LifecycleStep[] = [
      { id: 'a', label: 'A', state: 'done' },
      { id: 'b', label: 'B', state: 'done' },
      { id: 'c', label: 'C', state: 'failed', next: 'Retry' },
      { id: 'd', label: 'D', state: 'upcoming' },
    ];
    const { container } = render(<Lifecycle label="x" steps={steps} />);
    expect((container.querySelector('.lc-strip') as HTMLElement).style.getPropertyValue('--lc-i')).toBe('2');
  });

  it('marks the current step with a distinct marker class (filled in the stylesheet) and keeps the number', () => {
    const { container } = render(<Lifecycle label="x" steps={STEPS} />);
    const markers = container.querySelectorAll('.lc-marker');
    expect(markers[1]).toHaveClass('is-current');
    expect(markers[1]).toHaveTextContent('2');
    expect(markers[2]).toHaveClass('is-upcoming');
    expect(markers[2]).toHaveTextContent('3');
  });

  it('is left-aligned unless asked to centre', () => {
    const { container, rerender } = render(<Lifecycle label="x" steps={STEPS} />);
    expect(container.querySelector('.lc')).not.toHaveClass('is-center');
    rerender(<Lifecycle label="x" steps={STEPS} align="center" />);
    expect(container.querySelector('.lc')).toHaveClass('is-center');
  });

  it('shows the failed step\'s `next` when a current step has one too, and the caret points at it', () => {
    const steps: LifecycleStep[] = [
      { id: 'a', label: 'A', state: 'done' },
      { id: 'b', label: 'B', state: 'current', next: 'Approve it' },
      { id: 'c', label: 'C', state: 'failed', next: 'Retry it' },
      { id: 'd', label: 'D', state: 'upcoming' },
    ];
    const { container } = render(<Lifecycle label="x" steps={steps} />);
    const next = screen.getByRole('group', { name: 'What to do now: C' });
    expect(next).toHaveTextContent('Retry it');
    expect(next).toHaveClass('is-failed');
    expect(screen.queryByText('Approve it')).toBeNull();
    expect((container.querySelector('.lc-strip') as HTMLElement).style.getPropertyValue('--lc-i')).toBe('2');
    layout.setWidth(300);
    expect(container.querySelector('.lc-next-inline')).toHaveTextContent('Retry it');
    expect(container.querySelector('.lc-next-inline')!.closest('li')).toBe(screen.getAllByRole('listitem')[2]);
  });

  it('falls back to the current step when the failed one has no `next`', () => {
    const steps: LifecycleStep[] = [
      { id: 'b', label: 'B', state: 'current', next: 'Approve it' },
      { id: 'c', label: 'C', state: 'failed' },
    ];
    render(<Lifecycle label="x" steps={steps} />);
    expect(screen.getByRole('group', { name: 'What to do now: B' })).toHaveTextContent('Approve it');
  });
});
