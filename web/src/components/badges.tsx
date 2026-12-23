// Domain badges: severity, OS, status, health, capability. Every badge
// carries text (and for severity a level meter), so meaning never depends on
// colour alone.

import type { ReactNode } from 'react';
import { CircleCheck, CircleDashed, CircleSlash, CircleX, MinusCircle } from 'lucide-react';
import type { CapabilityStatus, HealthState, IncidentStatus, OsFamily } from '../api/types';
import { formatDateTime, formatRelative, humanize, isoString } from '../lib/format';
import { normalizeSeverity, SEVERITY_CODE, SEVERITY_LABEL, severityRank } from '../lib/severity';
import { Badge, cx } from './ui';
import { t } from '../i18n';

export function SeverityBadge({ value, compact }: { value: unknown; compact?: boolean }) {
  const s = normalizeSeverity(value);
  const rank = severityRank(s);
  return (
    <span className={cx('sev', `sev-${s}`, compact && 'sev-compact')} title={t('Severity: {severity}', { severity: SEVERITY_LABEL[s] })}>
      <span className="sev-meter" aria-hidden>
        {[0, 1, 2, 3, 4].map((i) => (
          <i key={i} className={i <= rank ? 'on' : undefined} />
        ))}
      </span>
      <span className="sev-text">{compact ? SEVERITY_CODE[s] : SEVERITY_LABEL[s]}</span>
    </span>
  );
}

/** Windows four-pane mark and Linux penguin-free "terminal" mark (no third-party logos). */
function OsGlyph({ os }: { os: OsFamily | string | null | undefined }) {
  if (os === 'windows') {
    return (
      <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden className="os-glyph">
        <rect x="1" y="1" width="6.3" height="6.3" />
        <rect x="8.7" y="1" width="6.3" height="6.3" />
        <rect x="1" y="8.7" width="6.3" height="6.3" />
        <rect x="8.7" y="8.7" width="6.3" height="6.3" />
      </svg>
    );
  }
  if (os === 'linux') {
    return (
      <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden className="os-glyph">
        <path d="M2 3.5 6.5 8 2 12.5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="square" />
        <rect x="8" y="11.2" width="6.5" height="2" />
      </svg>
    );
  }
  return null;
}

export function OsBadge({ os, detail }: { os: OsFamily | string | null | undefined; detail?: string }) {
  const label = os === 'windows' ? 'Windows' : os === 'linux' ? 'Linux' : t('Unknown OS');
  return (
    <span className={cx('os-badge', `os-${os ?? 'unknown'}`)} title={detail ? `${label} · ${detail}` : label}>
      <OsGlyph os={os} />
      <span>{label}</span>
    </span>
  );
}

export function OnlineBadge({ online, status }: { online: boolean; status?: string }) {
  if (status === 'revoked') return <span className="state-dot dot-bad">{t('Revoked')}</span>;
  if (status === 'disabled') return <span className="state-dot dot-muted">{t('Disabled')}</span>;
  return <span className={cx('state-dot', online ? 'dot-good' : 'dot-off')}>{online ? t('Online') : t('Offline')}</span>;
}

/** Marks a computer nobody is notified about when it goes offline. */
export function OftenOffBadge() {
  return (
    <Badge tone="muted" title={t('Marked as often switched off: no notification is sent when it goes offline or comes back.')}>
      {t('Often off')}
    </Badge>
  );
}

const INCIDENT_STATUS_TONE: Record<string, string> = {
  open: 'st-open',
  investigating: 'st-investigating',
  contained: 'st-contained',
  resolved: 'st-resolved',
  closed: 'st-closed',
  false_positive: 'st-fp',
};

export function IncidentStatusBadge({ status }: { status: IncidentStatus | string }) {
  return <span className={cx('status-badge', INCIDENT_STATUS_TONE[status] ?? 'st-closed')}>{humanize(status)}</span>;
}

const HEALTH_TONE: Record<string, string> = {
  healthy: 'dot-good',
  degraded: 'dot-warn',
  failed: 'dot-bad',
  starting: 'dot-info',
  stopped: 'dot-off',
  disabled: 'dot-muted',
  unavailable: 'dot-muted',
};

export function HealthBadge({ state, detail }: { state: HealthState | string | undefined; detail?: string }) {
  const s = state ?? 'stopped';
  return (
    <span className={cx('state-dot', HEALTH_TONE[s] ?? 'dot-off')} title={detail || undefined}>
      {humanize(s)}
    </span>
  );
}

const CAP_META: Record<CapabilityStatus, { label: string; cls: string; icon: ReactNode }> = {
  supported: { label: t('Supported'), cls: 'cap-supported', icon: <CircleCheck size={13} aria-hidden /> },
  limited: { label: t('Limited'), cls: 'cap-limited', icon: <CircleDashed size={13} aria-hidden /> },
  unavailable: { label: t('Unavailable'), cls: 'cap-unavailable', icon: <CircleX size={13} aria-hidden /> },
  not_implemented: { label: t('Not implemented'), cls: 'cap-notimpl', icon: <CircleSlash size={13} aria-hidden /> },
};

export function CapabilityBadge({ status }: { status: CapabilityStatus | string }) {
  const m = CAP_META[status as CapabilityStatus] ?? {
    label: humanize(status),
    cls: 'cap-notimpl',
    icon: <MinusCircle size={13} aria-hidden />,
  };
  return (
    <span className={cx('cap-badge', m.cls)}>
      {m.icon}
      {m.label}
    </span>
  );
}

export function BoolBadge({ value, yes = t('Yes'), no = t('No') }: { value: boolean | null | undefined; yes?: string; no?: string }) {
  if (value === null || value === undefined) return <span className="muted">—</span>;
  return <span className={cx('state-dot', value ? 'dot-good' : 'dot-off')}>{value ? yes : no}</span>;
}

/** Relative time with the absolute local and ISO value in the tooltip. */
export function Time({ value, absolute }: { value: string | null | undefined; absolute?: boolean }) {
  if (!value) return <span className="muted">—</span>;
  return (
    <time className="time" dateTime={isoString(value)} title={`${formatDateTime(value)} (${isoString(value)})`}>
      {absolute ? formatDateTime(value) : formatRelative(value)}
    </time>
  );
}
