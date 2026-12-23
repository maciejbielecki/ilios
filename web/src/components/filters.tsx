// Shared filter controls backed by real data (systems, agents).

import { useId, useState, type ReactNode } from 'react';
import { SlidersHorizontal, X } from 'lucide-react';
import { asItems } from '../api/client';
import { useApiQuery } from '../api/hooks';
import { SEVERITIES, type Agent, type ListResponse, type SystemRecord } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { SEVERITY_LABEL } from '../lib/severity';
import { Button, Select } from './ui';
import { t } from '../i18n';

export const RANGES = ['15m', '1h', '6h', '24h', '7d', '30d'] as const;
export type Range = (typeof RANGES)[number];

/** Default histogram bucket per range (server accepts `bucket`). */
export const BUCKET_FOR_RANGE: Record<string, string> = {
  '15m': '1m',
  '1h': '1m',
  '6h': '5m',
  '24h': '1h',
  '7d': '6h',
  '30d': '1d',
};

const RANGE_LABEL: Record<string, string> = {
  '15m': t('Last 15 minutes'),
  '1h': t('Last hour'),
  '6h': t('Last 6 hours'),
  '24h': t('Last 24 hours'),
  '7d': t('Last 7 days'),
  '30d': t('Last 30 days'),
};

export function TimeRangeSelect({ value, onChange, allowAll }: { value: string; onChange: (v: string) => void; allowAll?: boolean }) {
  return (
    <Select
      aria-label={t('Time range')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      options={[...(allowAll ? [{ value: '', label: t('All time') }] : []), ...RANGES.map((r) => ({ value: r, label: RANGE_LABEL[r] ?? r }))]}
    />
  );
}

export function useSystems() {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<SystemRecord>>(can('systems:read') ? '/systems' : null, { limit: 500 }, { staleTime: 60_000 });
  return { ...q, systems: asItems(q.data) };
}

export function SystemSelect({
  value,
  onChange,
  allLabel = t('All systems'),
  required,
  id,
}: {
  value: string;
  onChange: (v: string) => void;
  allLabel?: string;
  required?: boolean;
  id?: string;
}) {
  const { systems, isPending, isError } = useSystems();
  return (
    <Select
      id={id}
      aria-label={t('System')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={required ? (isPending ? t('Loading…') : t('Select a system')) : allLabel}
      disabled={isError && systems.length === 0}
      options={systems.map((s) => ({ value: s.id, label: s.name }))}
    />
  );
}

export function useAgents(systemId?: string) {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<Agent>>(can('agents:read') ? '/agents' : null, { system_id: systemId, limit: 500 }, { staleTime: 30_000 });
  return { ...q, agents: asItems(q.data) };
}

export function AgentSelect({
  value,
  onChange,
  systemId,
  allLabel = t('All agents'),
  id,
}: {
  value: string;
  onChange: (v: string) => void;
  systemId?: string;
  allLabel?: string;
  id?: string;
}) {
  const { agents } = useAgents(systemId || undefined);
  return (
    <Select
      id={id}
      aria-label={t('Agent')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={allLabel}
      options={agents.map((a) => ({ value: a.id, label: `${a.name || a.hostname} (${a.os_family})` }))}
    />
  );
}

export function SeveritySelect({
  value,
  onChange,
  label = t('Min. severity'),
  allLabel = t('Any severity'),
  id,
}: {
  value: string;
  onChange: (v: string) => void;
  label?: string;
  allLabel?: string;
  id?: string;
}) {
  return (
    <Select
      id={id}
      aria-label={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={allLabel}
      options={SEVERITIES.map((s) => ({ value: s, label: `≥ ${SEVERITY_LABEL[s]}` }))}
    />
  );
}

export function OsSelect({ value, onChange, id }: { value: string; onChange: (v: string) => void; id?: string }) {
  return (
    <Select
      id={id}
      aria-label={t('Operating system')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={t('Any OS')}
      options={[
        { value: 'windows', label: 'Windows' },
        { value: 'linux', label: 'Linux' },
      ]}
    />
  );
}

export function MoreFilters({
  activeCount,
  onClear,
  children,
  label = t('More filters'),
}: {
  activeCount: number;
  onClear?: () => void;
  children: ReactNode;
  label?: string;
}) {
  const [open, setOpen] = useState(activeCount > 0);
  const id = useId();
  return (
    <>
      <Button
        variant="ghost"
        aria-expanded={open}
        aria-controls={id}
        icon={<SlidersHorizontal size={14} aria-hidden />}
        onClick={() => setOpen((o) => !o)}
      >
        {label}
        {activeCount > 0 ? <span className="more-filters-count">{activeCount}</span> : null}
      </Button>
      {onClear && activeCount > 0 ? (
        <Button variant="ghost" icon={<X size={14} aria-hidden />} onClick={onClear}>
          {t('Clear filters')}
        </Button>
      ) : null}
      {open ? (
        <div className="more-filters-row" id={id}>
          {children}
        </div>
      ) : null}
    </>
  );
}
