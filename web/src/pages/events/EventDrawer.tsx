// Event detail drawer: fetches the full event (`GET /events/{id}?ts=`) and
// shows it as structured sections plus raw JSON. When the event is no longer
// stored (retention) the snapshot/row supplied by the caller is shown.

import { Fragment, useState, type ReactNode } from 'react';
import { FilePlus2 } from 'lucide-react';
import { Link, useNavigate } from 'react-router';
import { useApiQuery } from '../../api/hooks';
import { useAuth } from '../../auth/AuthContext';
import type { EventRow, IliosEvent } from '../../api/types';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { CodeBlock, JsonView } from '../../components/JsonView';
import { ErrorPanel } from '../../components/QueryState';
import { Badge, Button, Drawer, KeyValue, Mono, Skeleton, Tabs, Tags } from '../../components/ui';
import { AgentRef, SystemRef } from '../../components/refs';
import { formatBytes, humanize } from '../../lib/format';
import { fullEvent } from './eventFields';
import '../../styles/events.css';

export type EventResponse = IliosEvent | (EventRow & { data?: IliosEvent });

export function unwrap(r: EventResponse | undefined): { ev: IliosEvent; row?: EventRow } | null {
  if (!r) return null;
  const maybeRow = r as EventRow;
  if (maybeRow.data && typeof maybeRow.data === 'object' && 'category' in maybeRow.data) return { ev: maybeRow.data, row: maybeRow };
  return { ev: r as IliosEvent };
}

function m(v: unknown): ReactNode {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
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
          {all ? 'Show less' : 'Show all'}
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
        <OsBadge os={ev.os} />
        <Badge>{humanize(ev.category)}</Badge>
        {hideHeadline ? null : (
          <Badge tone="info">
            <span className="mono">{ev.action}</span>
          </Badge>
        )}
        {ev.outcome && ev.outcome !== 'unknown' ? (
          <span title={`Outcome of the action: ${ev.outcome}`}>
            <Badge tone={ev.outcome === 'failure' ? 'bad' : ev.outcome === 'success' ? 'good' : 'muted'}>Outcome: {ev.outcome}</Badge>
          </span>
        ) : null}
      </div>
      {ev.message && !hideHeadline ? <p style={{ margin: 0 }}>{ev.message}</p> : null}
      <Section
        title="Summary"
        items={[
          ['Time', <Time value={ev.ts} absolute />],
          ['Observed', ev.observed_at && ev.observed_at !== ev.ts ? <Time value={ev.observed_at} absolute /> : null],
          ['Host', m(ev.host)],
          ['System', ev.system_id ? <SystemRef id={ev.system_id} name={row?.system_name} /> : null],
          ['Agent', ev.agent_id ? <AgentRef id={ev.agent_id} name={row?.agent_name} /> : null],
          ['Module', m(ev.module)],
          ['Event id', m(ev.id)],
        ]}
      />
      <Section
        title="Actor"
        items={[
          ['User', m(ev.actor?.user)],
          ['Domain', m(ev.actor?.domain)],
          ['Id / SID', m(ev.actor?.id)],
          ['Effective id', m(ev.actor?.effective_id)],
          ['Session', m(ev.actor?.session)],
        ]}
      />
      {p ? (
        <Section
          title="Process"
          items={[
            ['Name', m(p.name)],
            ['PID', m(p.pid)],
            ['Executable', m(p.exe)],
            ['Command line', p.cmdline ? <CommandBlock>{p.cmdline}</CommandBlock> : null],
            ['User', m(p.user)],
            ['Working dir', m(p.cwd)],
            ['Parent', m(p.parent_name)],
            ['Parent PID', m(p.ppid)],
            ['Parent exe', m(p.parent_exe)],
            ['Parent cmdline', p.parent_cmdline ? <CommandBlock>{p.parent_cmdline}</CommandBlock> : null],
            ['SHA-256', m(p.sha256)],
            ['Integrity', m(p.integrity)],
            ['Elevated', m(p.elevated)],
            ['Started', p.start_time ? <Time value={p.start_time} absolute /> : null],
            ['Exit code', m(p.exit_code)],
            ['Container', m(p.container_id)],
          ]}
        />
      ) : null}
      {f ? (
        <Section
          title="File"
          items={[
            ['Path', m(f.path)],
            ['Previous path', m(f.old_path)],
            ['Size', f.size != null ? <Mono>{formatBytes(f.size)}</Mono> : null],
            ['SHA-256', m(f.sha256)],
            ['Previous SHA-256', m(f.old_sha256)],
            ['Owner', m(f.owner)],
            ['Mode', f.mode ? <Mono>{f.old_mode ? `${f.old_mode} → ${f.mode}` : f.mode}</Mono> : null],
            ['Executable', m(f.executable)],
            ['Modified', f.mtime ? <Time value={f.mtime} absolute /> : null],
          ]}
        />
      ) : null}
      {n ? (
        <Section
          title="Network"
          items={[
            ['Direction', m(n.direction)],
            ['Protocol', m(n.protocol)],
            ['Source', n.src_ip ? <Mono>{`${n.src_ip}${n.src_port != null ? `:${n.src_port}` : ''}`}</Mono> : null],
            ['Destination', n.dst_ip ? <Mono>{`${n.dst_ip}${n.dst_port != null ? `:${n.dst_port}` : ''}`}</Mono> : null],
            ['Destination host', m(n.dst_host)],
            ['DNS query', m(n.dns_query)],
            ['DNS answers', n.dns_answers?.length ? <Mono>{n.dns_answers.join(', ')}</Mono> : null],
            ['Bytes sent', n.bytes_sent != null ? <Mono>{formatBytes(n.bytes_sent)}</Mono> : null],
            ['Bytes received', n.bytes_received != null ? <Mono>{formatBytes(n.bytes_received)}</Mono> : null],
            ['State', m(n.state)],
            ['Interface', m(n.interface)],
          ]}
        />
      ) : null}
      {a ? (
        <Section
          title="Authentication"
          items={[
            ['User', m(a.user)],
            ['Domain', m(a.domain)],
            ['Method', m(a.method)],
            ['Service', m(a.service)],
            ['Logon type', m(a.logon_type)],
            ['Source', a.src_ip ? <Mono>{`${a.src_ip}${a.src_port != null ? `:${a.src_port}` : ''}`}</Mono> : null],
            ['Source host', m(a.src_host)],
            ['Reason', m(a.reason)],
            ['Target user', m(a.target_user)],
            ['Command', a.command ? <CommandBlock>{a.command}</CommandBlock> : null],
          ]}
        />
      ) : null}
      {s ? (
        <Section
          title="Service"
          items={[
            ['Name', m(s.name)],
            ['Display name', s.display_name ?? null],
            ['State', s.state ? <Mono>{s.previous_state ? `${s.previous_state} → ${s.state}` : s.state}</Mono> : null],
            ['Start type', m(s.start_type)],
            ['Executable', m(s.exe)],
            ['Account', m(s.account)],
            ['PID', m(s.pid)],
          ]}
        />
      ) : null}
      {r ? (
        <Section
          title="Registry"
          items={[
            ['Key', m(r.key)],
            ['Value name', m(r.value_name)],
            ['Type', m(r.value_type)],
            ['Data', m(r.value_data)],
            ['Previous data', m(r.old_value_data)],
          ]}
        />
      ) : null}
      {ev.metrics?.length ? (
        <Section title="Metrics" items={ev.metrics.map((x) => [x.name, <Mono>{`${x.value}${x.unit ? ` ${x.unit}` : ''}`}</Mono>])} />
      ) : null}
      {src ? (
        <Section
          title="Source"
          items={[
            ['Mechanism', m(src.kind)],
            ['Channel / unit', m(src.name)],
            ['Provider', m(src.provider)],
            ['Native code', m(src.code)],
            ['Record id', m(src.record_id)],
          ]}
        />
      ) : null}
      {ev.fields && Object.keys(ev.fields).length > 0 ? (
        <Section title="Fields" items={Object.entries(ev.fields).map(([k, v]) => [k, m(v)])} />
      ) : null}
      {ev.tags?.length ? (
        <div>
          <div className="section-title">Tags</div>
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
            <span>{shown.ev.message || humanize(shown.ev.action)}</span>
            <Badge tone="info">
              <span className="mono">{shown.ev.action}</span>
            </Badge>
          </span>
        ) : (
          'Event'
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
              Create rule from this event
            </Button>
          ) : null}
          {shown?.ev.agent_id ? (
            <Link className="btn btn-ghost btn-sm" to={`/agents/${shown.ev.agent_id}`} title="Open the agent that reported this event">
              Open agent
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
              The stored event could not be loaded ({q.error?.status ? `HTTP ${q.error.status}` : q.error?.message}); showing the copy captured
              with this record.
            </div>
          ) : null}
          <Tabs
            tabs={[
              { value: 'fields', label: 'Structured', content: <EventDetails ev={shown.ev} row={shown.row} hideHeadline /> },
              { value: 'json', label: 'JSON', content: <JsonView value={shown.ev} maxHeight="70vh" /> },
              ...(shown.ev.raw
                ? [{ value: 'raw', label: 'Raw record', content: <CodeBlock copy maxHeight="70vh">{shown.ev.raw}</CodeBlock> }]
                : []),
            ]}
          />
        </>
      ) : null}
    </Drawer>
  );
}
