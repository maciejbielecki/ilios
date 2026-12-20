import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Summary } from './Summary';

describe('Summary layout', () => {
  it('gives the neutral tone a quiet info icon, never an empty icon span', () => {
    const { container } = render(<Summary>Neutral lead sentence.</Summary>);
    const icon = container.querySelector('.summary-icon')!;
    expect(icon.querySelector('svg')).not.toBeNull();
    expect(icon).toHaveAttribute('aria-hidden', 'true');
    expect(container.querySelector('.sr-only')).toBeNull(); // still announces nothing extra
  });

  it('never renders an icon span without an icon', () => {
    for (const tone of ['ok', 'warn', 'bad', 'off', 'neutral'] as const) {
      const { container, unmount } = render(<Summary tone={tone}>x</Summary>);
      expect(container.querySelector('.summary-icon')!.children.length, tone).toBeGreaterThan(0);
      unmount();
    }
  });

  it('puts the text and the actions in one body next to the icon, so wrapped actions align with the text', () => {
    const { container } = render(<Summary actions={<button type="button">Review</button>}>Three things.</Summary>);
    const root = container.querySelector('.summary')!;
    const body = root.querySelector(':scope > .summary-body')!;
    expect(Array.from(root.children).map((c) => c.className)).toEqual(['summary-icon', 'summary-body']);
    expect(Array.from(body.children).map((c) => c.className)).toEqual(['summary-text', 'summary-actions']);
    expect(screen.getByRole('button', { name: 'Review' }).closest('.summary-body')).toBe(body);
  });

  it('has no actions block without actions', () => {
    const { container } = render(<Summary>Just text.</Summary>);
    expect(container.querySelector('.summary-actions')).toBeNull();
  });
});
