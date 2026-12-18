import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SeverityBadge } from '../components/badges';
import { compareSeverity, normalizeSeverity, severitiesAtLeast, severityLabel, severityRank } from './severity';
import { formatBytes, formatConfidence, formatDuration, formatRelative, humanize, incidentRef } from './format';

describe('severity', () => {
  it('normalizes strings, aliases and numbers', () => {
    expect(normalizeSeverity('HIGH')).toBe('high');
    expect(normalizeSeverity('informational')).toBe('info');
    expect(normalizeSeverity('moderate')).toBe('medium');
    expect(normalizeSeverity(4)).toBe('critical');
    expect(normalizeSeverity(9)).toBe('critical');
    expect(normalizeSeverity(-1)).toBe('info');
    expect(normalizeSeverity('2')).toBe('medium');
    expect(normalizeSeverity(undefined)).toBe('info');
    expect(normalizeSeverity('bogus')).toBe('info');
  });
  it('ranks and compares', () => {
    expect(severityRank('critical')).toBe(4);
    expect(compareSeverity('high', 'low')).toBeGreaterThan(0);
    expect(severitiesAtLeast('high')).toEqual(['high', 'critical']);
    expect(severityLabel(1)).toBe('Low');
  });
  it('renders a badge that conveys level by text and meter, not colour alone', () => {
    const { container } = render(<SeverityBadge value="high" />);
    expect(screen.getByText('High')).toBeInTheDocument();
    expect(container.querySelectorAll('.sev-meter i.on')).toHaveLength(4);
    expect(container.firstElementChild).toHaveAttribute('title', 'Severity: High');
    const { container: c2 } = render(<SeverityBadge value={0} compact />);
    expect(c2.querySelectorAll('.sev-meter i.on')).toHaveLength(1);
    expect(c2.textContent).toContain('INFO');
  });
});

describe('format', () => {
  it('formats relative time', () => {
    const now = Date.parse('2026-06-01T12:00:00Z');
    expect(formatRelative('2026-06-01T11:59:58Z', now)).toBe('just now');
    expect(formatRelative('2026-06-01T11:59:00Z', now)).toBe('1m ago');
    expect(formatRelative('2026-06-01T09:00:00Z', now)).toBe('3h ago');
    expect(formatRelative('2026-06-01T12:05:00Z', now)).toBe('in 5m');
    expect(formatRelative(null, now)).toBe('never');
  });
  it('formats sizes, durations, confidence and refs', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatDuration(3725)).toBe('1h 2m');
    expect(formatConfidence(0.873)).toBe('87%');
    expect(humanize('scheduled_task')).toBe('Scheduled task');
    expect(incidentRef({ number: 42 })).toBe('INC-000042');
    expect(incidentRef({ ref: 'INC-000007', number: 1 })).toBe('INC-000007');
  });
});
