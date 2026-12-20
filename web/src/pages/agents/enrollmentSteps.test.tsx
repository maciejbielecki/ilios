import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import type { Agent } from '../../api/types';
import { Lifecycle } from '../../components/Lifecycle';
import { enrollmentSteps, enrollmentSummary } from './EnrollmentPage';

const states = (s: Parameters<typeof enrollmentSteps>[0]) => enrollmentSteps(s).map((x) => x.state);

describe('enrollmentSteps: exactly one step is current', () => {
  it('starts at the system choice', () => expect(states({ created: false, connected: false, dead: null })).toEqual(['current', 'upcoming', 'upcoming', 'upcoming']));
  it('moves to installing once the command exists', () => expect(states({ created: true, connected: false, dead: null })).toEqual(['done', 'current', 'upcoming', 'upcoming']));
  it('is done when the host connected', () => expect(states({ created: true, connected: true, dead: null })).toEqual(['done', 'done', 'done', 'done']));
  it.each([
    ['revoked', /was revoked/],
    ['expired', /has expired/],
    ['used', /used up/],
  ] as const)('after the command is %s the flow returns to step 1 and says what to do', (dead, re) => {
    const steps = enrollmentSteps({ created: true, connected: false, dead });
    expect(steps.map((x) => x.state)).toEqual(['current', 'upcoming', 'upcoming', 'upcoming']);
    const { container } = render(<Lifecycle label="Steps" steps={steps} />);
    expect(container.textContent).toMatch(re);
    expect(container.textContent).toMatch(/Create another install command/);
    expect(container.textContent).not.toMatch(/Run the command shown below/);
    expect(container.textContent).not.toMatch(/Failed/);
  });
  it('announces the current step', () => {
    render(<Lifecycle label="Steps" steps={enrollmentSteps({ created: false, connected: false, dead: null })} />);
    expect(screen.getAllByText(/Current step/)).toHaveLength(1);
  });
});

describe('enrollmentSummary', () => {
  const host = { name: 'DESKTOP-1', hostname: 'DESKTOP-1' } as Agent;
  it.each([
    [{ created: false, connected: undefined, dead: null, systemName: '' }, 'neutral', /No command yet/],
    [{ created: true, connected: undefined, dead: null, systemName: 'Web shop' }, 'neutral', /Waiting for a host to connect to Web shop/],
    [{ created: true, connected: host, dead: null, systemName: 'x' }, 'ok', /Connected: DESKTOP-1 is reporting/],
    [{ created: true, connected: undefined, dead: 'revoked', systemName: 'x' }, 'warn', /was revoked.*create another/],
  ] as const)('%#', (st, tone, re) => {
    const r = enrollmentSummary(st as never);
    expect(r.tone).toBe(tone);
    expect(r.text).toMatch(re);
  });
});
