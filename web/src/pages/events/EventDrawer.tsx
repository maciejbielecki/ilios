// Event detail drawer: fetches the full event (`GET /events/{id}?ts=`) and
// shows it as structured sections plus raw JSON. When the event is no longer
// stored (retention) the snapshot/row supplied by the caller is shown.

import { Fragment, useState, type ReactNode } from 'react';
import { FilePlus2 } from 'lucide-react';
import { Link, useNavigate } from 'react-router';
import { useApiQuery } from '../../api/hooks';
import { sourcePath } from '../../api/intake';
import { useAuth } from '../../auth/AuthContext';
import type { EventRow, IliosEvent } from '../../api/types';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { CodeBlock, JsonView } from '../../components/JsonView';
import { ErrorPanel } from '../../components/QueryState';
import { Badge, Button, Drawer, KeyValue, Mono, Skeleton, Tabs, Tags } from '../../components/ui';
import { AgentRef, SystemRef } from '../../components/refs';
import { formatBytes, humanize } from '../../lib/format';
import { StopProcessButton } from '../agents/HostActionDialogs';
import { fullEvent } from './eventFields';
import { actionTitle, serviceState } from './eventReadable';
import '../../styles/events.css';
import { t, tid } from '../../i18n';

export type EventResponse = IliosEvent | (EventRow & { data?: IliosEvent });

export function unwrap(r: EventResponse | undefined): { ev: IliosEvent; row?: EventRow } | null {
  if (!r) return null;
  const maybeRow = r as EventRow;
  if (maybeRow.data && typeof maybeRow.data === 'object' && 'category' in maybeRow.data) return { ev: maybeRow.data, row: maybeRow };
  return { ev: r as IliosEvent };
}

function m(v: unknown): ReactNode {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'boolean') return v ? t('yes') : t('no');
  if (typeof v === 'object') return <Mono>{JSON.stringify(v)}</Mono>;
  return <Mono className="ev-wrap">{softBreaks(String(v))}</Mono>;
}

/** Text with break opportunities after path / name separators, so a long value wraps at them and is only cut when a token cannot fit. */
export function softBreaks(text: string): ReactNode {
  const parts = text.split(/([\\/:;,|=?&@])/);
  if (parts.length === 1) return text;
  return parts.map((p, i) => (i % 2 === 1 ? <Fragment key={i}>{p}<wbr /></Fragment> : p));
}

/** Lines a command line is estimated to need in the drawer (about 50 characters per line). */
const CLAMP_LINES = 12;
function estimateLines(text: string): number {
  return text.split('\n').reduce((n, l) => n + Math.max(1, Math.ceil(l.length / 50)), 0);
}

/** A command line: capped at about 12 lines with "Show all" / "Show less"; the copy button always copies everything. */
export function CommandBlock({ children }: { children: string }) {
  const [all, setAll] = useState(false);
  const long = estimateLines(children) > CLAMP_LINES;
  return (
    <div className="ev-command">
      <CodeBlock copy maxHeight={long && !all ? `calc(${CLAMP_LINES} * 1.5em + 22px)` : '70vh'}>
        {children}
      </CodeBlock>
      {long ? (
        <button type="button" className="btn btn-ghost btn-sm" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? t('Show less') : t('Show all')}
        </button>
      ) : null}
    </div>
  );
}

function present(items: [string, ReactNode][]): [string, ReactNode][] {
  return items.filter(([, v]) => v !== null && v !== undefined && v !== '');
}

function Section({ title, items }: { title: string; items: [string, ReactNode][] }) {
  const p = present(items);
  if (p.length === 0) return null;
  return (
    <div>
      <div className="section-title">{title}</div>
      <KeyValue items={p} />
    </div>
  );
}

export function EventDetails({ ev, row, hideHeadline }: { ev: IliosEvent; row?: EventRow; /** The caller already shows the message and the action (the drawer title). */ hideHeadline?: boolean }) {
  const p = ev.process;
  const f = ev.file;
  const n = ev.network;
  const a = ev.auth;
  const s = ev.service;
  const r = ev.registry;
  const src = ev.source;
  return (
    <div className="stack">
      <div className="row">
        <SeverityBadge value={ev.severity} />
        {row?.agent_kind === 'device' ? <Badge>{t('Device')}</Badge> : <OsBadge os={ev.os} />}
        <Badge>{humanize(ev.category)}</Badge>
        {hideHeadline ? null : (
          <Badge tone="info">
            <span className="mono">{ev.action}</span>
          </Badge>
        )}
        {ev.outcome && ev.outcome !== 'unknown' ? (
          <span title={t('Outcome of the action: {outcome}', { outcome: tid(`outcome.${ev.outcome}`, ev.outcome) })}>
            <Badge tone={ev.outcome === 'failure' ? 'bad' : ev.outcome === 'success' ? 'good' : 'muted'}>{t('Outcome: {outcome}', { outcome: tid(`outcome.${ev.outcome}`, ev.outcome) })}</Badge>
          </span>
        ) : null}
      </div>
      {ev.message && !hideHeadline ? <p style={{ margin: 0 }}>{ev.message}</p> : null}
      <Section
        title={t('Summary')}
        items={[
          [t('Time'), <Time value={ev.ts} absolute />],
          [t('Observed'), ev.observed_at && ev.observed_at !== ev.ts ? <Time value={ev.observed_at} absolute /> : null],
          [t('Host'), m(ev.host)],
          [t('System'), ev.system_id ? <SystemRef id={ev.system_id} name={row?.system_name} /> : null],
          [row?.agent_kind === 'device' ? t('Device') : t('Agent'), ev.agent_id ? <AgentRef id={ev.agent_id} name={row?.agent_name} kind={row?.agent_kind} /> : null],
          [t('Module'), m(ev.module)],
          [t('Event id'), m(ev.id)],
        ]}
      />
      <Section
        title={t('Actor')}
        items={[
          [t('User'), m(ev.actor?.user)],
          [t('Domain'), m(ev.actor?.domain)],
          [t('Id / SID'), m(ev.actor?.id)],
          [t('Effective id'), m(ev.actor?.effective_id)],
          [t('Session'), m(ev.actor?.session)],
        ]}
      />
      {p ? (
        <Section
          title={t('Process')}
          items={[
            [t('Name'), m(p.name)],
            ['PID', m(p.pid)],
            [t('Executable'), m(p.exe)],
            [t('Command line'), p.cmdline ? <CommandBlock>{p.cmdline}</CommandBlock> : null],
            [t('User'), m(p.user)],
            [t('Working dir'), m(p.cwd)],
            [t('Parent'), m(p.parent_name)],
            [t('Parent PID'), m(p.ppid)],
            [t('Parent exe'), m(p.parent_exe)],
            [t('Parent cmdline'), p.parent_cmdline ? <CommandBlock>{p.parent_cmdline}</CommandBlock> : null],
            ['SHA-256', m(p.sha256)],
            [t('Integrity'), m(p.integrity && tid(`integrity.${p.integrity.toLowerCase()}`, p.integrity))],
            [t('Elevated'), m(p.elevated)],
            [t('Started'), p.start_time ? <Time value={p.start_time} absolute /> : null],
            [t('Exit code'), m(p.exit_code)],
            [t('Container'), m(p.container_id)],
          ]}
        />
      ) : null}
      {f ? (
        <Section
          title={t('File')}
          items={[
            [t('Path'), m(f.path)],
            [t('Previous path'), m(f.old_path)],
            [t('Size'), f.size != null ? <Mono>{formatBytes(f.size)}</Mono> : null],
            ['SHA-256', m(f.sha256)],
            [t('Previous SHA-256'), m(f.old_sha256)],
            [t('Owner'), m(f.owner)],
            [t('Mode'), f.mode ? <Mono>{f.old_mode ? `${f.old_mode} → ${f.mode}` : f.mode}</Mono> : null],
            [t('Executable'), m(f.executable)],
            [t('Modified'), f.mtime ? <Time value={f.mtime} absolute /> : null],
          ]}
        />
      ) : null}
      {n ? (
        <Section
          title={t('Network')}
          items={[
            [t('Direction'), m(n.direction && tid(`direction.${n.direction}`, n.direction))],
            [t('Protocol'), m(n.protocol)],
            [t('Source'), n.src_ip ? <Mono>{`${n.src_ip}${n.src_port != null ? `:${n.src_port}` : ''}`}</Mono> : null],
            [t('Destination'), n.dst_ip ? <Mono>{`${n.dst_ip}${n.dst_port != null ? `:${n.dst_port}` : ''}`}</Mono> : null],
            [t('Destination host'), m(n.dst_host)],
            [t('DNS query'), m(n.dns_query)],
            [t('DNS answers'), n.dns_answers?.length ? <Mono>{n.dns_answers.join(', ')}</Mono> : null],
            [t('Bytes sent'), n.bytes_sent != null ? <Mono>{formatBytes(n.bytes_sent)}</Mono> : null],
            [t('Bytes received'), n.bytes_received != null ? <Mono>{formatBytes(n.bytes_received)}</Mono> : null],
            [t('State'), m(n.state)],
            [t('Interface'), m(n.interface)],
          ]}
        />
      ) : null}
      {a ? (
        <Section
          title={t('Authentication')}
          items={[
            [t('User'), m(a.user)],
            [t('Domain'), m(a.domain)],
            [t('Method'), m(a.method)],
            [t('Service'), m(a.service)],
            [t('Logon type'), m(a.logon_type)],
            [t('Source'), a.src_ip ? <Mono>{`${a.src_ip}${a.src_port != null ? `:${a.src_port}` : ''}`}</Mono> : null],
            [t('Source host'), m(a.src_host)],
            [t('Reason'), m(a.reason)],
            [t('Target user'), m(a.target_user)],
            [t('Command'), a.command ? <CommandBlock>{a.command}</CommandBlock> : null],
          ]}
        />
      ) : null}
      {s ? (
        <Section
          title={t('Service')}
          items={[
            [t('Name'), m(s.name)],
            [t('Display name'), s.display_name ?? null],
            [t('State'), m(serviceState(s))],
            [t('Start type'), m(s.start_type && tid(`start.${s.start_type}`, s.start_type))],
            [t('Executable'), m(s.exe)],
            [t('Account'), m(s.account)],
            ['PID', m(s.pid)],
          ]}
        />
      ) : null}
      {r ? (
        <Section
          title={t('Registry')}
          items={[
            [t('Key'), m(r.key)],
            [t('Value name'), m(r.value_name)],
            [t('Type'), m(r.value_type)],
            [t('Data'), m(r.value_data)],
            [t('Previous data'), m(r.old_value_data)],
          ]}
        />
      ) : null}
      {ev.metrics?.length ? (
        <Section title={t('Metrics')} items={ev.metrics.map((x) => [x.name, <Mono>{`${x.value}${x.unit ? ` ${x.unit}` : ''}`}</Mono>])} />
      ) : null}
      {src ? (
        <Section
          title={t('Source')}
          items={[
            [t('Mechanism'), m(src.kind)],
            [t('Channel / unit'), m(src.name)],
            [t('Provider'), m(src.provider)],
            [t('Native code'), m(src.code)],
            [t('Record id'), m(src.record_id)],
          ]}
        />
      ) : null}
      {ev.fields && Object.keys(ev.fields).length > 0 ? (
        <Section title={t('Fields')} items={Object.entries(ev.fields).map(([k, v]) => [k, m(v)])} />
      ) : null}
      {ev.tags?.length ? (
        <div>
          <div className="section-title">{t('Tags')}</div>
          <Tags tags={ev.tags} />
        </div>
      ) : null}
    </div>
  );
}

export function EventDrawer({
  open,
  onOpenChange,
  eventId,
  ts,
  fallback,
  fallbackRow,
  onCreateRule,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  eventId: string | null;
  ts?: string | null;
  /** Snapshot (incident) or row data shown when the stored event is unavailable. */
  fallback?: IliosEvent | null;
  fallbackRow?: EventRow | null;
  /** Called instead of the default navigation to `/rules/new` when "Create rule from this event" is used. */
  onCreateRule?: (ev: IliosEvent) => void;
}) {
  const { can } = useAuth();
  const navigate = useNavigate();
  const q = useApiQuery<EventResponse>(open && eventId ? `/events/${eventId}` : null, { ts: ts ?? undefined }, { placeholderData: undefined, retry: false });
  const fetched = unwrap(q.data);
  const fb: { ev: IliosEvent; row?: EventRow } | null = fallback
    ? { ev: fallback, row: fallbackRow ?? undefined }
    : fallbackRow
      ? { ev: fullEvent(fallbackRow), row: fallbackRow }
      : null;
  const shown = fetched ?? (q.isError ? fb : null);

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title={
        shown ? (
          <span className="event-drawer-title">
            <span>{shown.ev.message || actionTitle(shown.ev.action)}</span>
            <Badge tone="info">
              <span className="mono">{shown.ev.action}</span>
            </Badge>
          </span>
        ) : (
          t('Event')
        )
      }
      actions={
        <>
          {shown && can('rules:write') ? (
            <Button
              size="sm"
              icon={<FilePlus2 size={13} aria-hidden />}
              onClick={() => {
                if (onCreateRule) onCreateRule(shown.ev);
                else navigate(`/rules/new?event=${encodeURIComponent(shown.ev.id)}`, { state: { event: shown.ev } });
              }}
            >
              {t('Create rule from this event')}
            </Button>
          ) : null}
          {fetched ? <StopProcessButton ev={fetched.ev} row={fetched.row ?? fallbackRow} /> : null}
          {shown?.ev.agent_id ? (
            <Link className="btn btn-ghost btn-sm" to={sourcePath(shown.ev.agent_id, shown.row?.agent_kind)} title={shown.row?.agent_kind === 'device' ? undefined : t('Open the agent that reported this event')}>
              {shown.row?.agent_kind === 'device' ? t('Open device') : t('Open agent')}
            </Link>
          ) : null}
        </>
      }
    >
      {!shown && q.isError ? <ErrorPanel error={q.error} onRetry={() => void q.refetch()} /> : null}
      {!shown && !q.isError ? <Skeleton rows={10} /> : null}
      {shown ? (
        <>
          {!fetched && q.isError ? (
            <div className="banner banner-warn" role="note">
              {t('The stored event could not be loaded ({reason}); showing the copy captured with this record.', { reason: q.error.status ? t('HTTP {status}', { status: q.error.status }) : q.error.message })}
            </div>
          ) : null}
          <Tabs
            tabs={[
              { value: 'fields', label: t('Structured'), content: <EventDetails ev={shown.ev} row={shown.row} hideHeadline /> },
              { value: 'json', label: 'JSON', content: <JsonView value={shown.ev} maxHeight="70vh" /> },
              ...(shown.ev.raw
                ? [{ value: 'raw', label: t('Raw record'), content: <CodeBlock copy maxHeight="70vh">{shown.ev.raw}</CodeBlock> }]
                : []),
            ]}
          />
        </>
      ) : null}
    </Drawer>
  );
}
