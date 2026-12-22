import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import type { Agent } from '../../api/types';
import { Lifecycle } from '../../components/Lifecycle';
import { enrollmentSteps, enrollmentSummary } from './EnrollmentPage';

const at = (connected: number, total = 1) => ({ connected, total, complete: connected >= total });
const states = (s: Parameters<typeof enrollmentSteps>[0]) => enrollmentSteps(s).map((x) => x.state);

describe('enrollmentSteps: exactly one step is current', () => {
  it('starts at the system choice', () => expect(states({ created: false, progress: null, dead: null })).toEqual(['current', 'upcoming', 'upcoming']));
  it('moves to installing once the code exists', () => expect(states({ created: true, progress: at(0), dead: null })).toEqual(['done', 'current', 'upcoming']));
  it('is done when the computer connected', () => expect(states({ created: true, progress: at(1), dead: null })).toEqual(['done', 'done', 'done']));
  it('is not done after the first of many computers', () => {
    expect(states({ created: true, progress: at(12, 50), dead: null })).toEqual(['done', 'done', 'current']);
    expect(enrollmentSteps({ created: true, progress: at(12, 50), dead: null })[2]!.caption).toBe('12 of 50 connected');
  });
  it.each([
    ['revoked', /was revoked/],
    ['expired', /has expired/],
    ['used', /used up/],
  ] as const)('after the code is %s the flow returns to step 1 and says what to do', (dead, re) => {
    const steps = enrollmentSteps({ created: true, progress: at(0), dead });
    expect(steps.map((x) => x.state)).toEqual(['current', 'upcoming', 'upcoming']);
    const { container } = render(<Lifecycle label="Steps" steps={steps} />);
    expect(container.textContent).toMatch(re);
    expect(container.textContent).toMatch(/Create another install code/);
    expect(container.textContent).not.toMatch(/Follow the steps below/);
    expect(container.textContent).not.toMatch(/Failed/);
  });
  it('announces the current step', () => {
    render(<Lifecycle label="Steps" steps={enrollmentSteps({ created: false, progress: null, dead: null })} />);
    expect(screen.getAllByText(/Current step/)).toHaveLength(1);
  });
});

describe('enrollmentSummary', () => {
  const host = { name: 'DESKTOP-1', hostname: 'DESKTOP-1' } as Agent;
  it.each([
    [{ created: false, progress: null, latest: undefined, dead: null, systemName: '' }, 'neutral', /Three steps/],
    [{ created: true, progress: at(0), latest: undefined, dead: null, systemName: 'Web shop' }, 'neutral', /Waiting for the computer to connect/],
    [{ created: true, progress: at(1), latest: host, dead: null, systemName: 'x' }, 'ok', /Connected: DESKTOP-1 is reporting/],
    [{ created: true, progress: at(12, 50), latest: host, dead: null, systemName: 'x' }, 'neutral', /12 of 50 computers are connected/],
    [{ created: true, progress: at(50, 50), latest: host, dead: null, systemName: 'x' }, 'ok', /All 50 computers/],
    [{ created: true, progress: at(12, 50), latest: host, dead: 'expired', systemName: 'x' }, 'warn', /has expired.*12 of 50/],
    [{ created: true, progress: at(0), latest: undefined, dead: 'revoked', systemName: 'x' }, 'warn', /was revoked.*create another/],
  ] as const)('%#', (st, tone, re) => {
    const r = enrollmentSummary(st as never);
    expect(r.tone).toBe(tone);
    expect(r.text).toMatch(re);
  });
});
