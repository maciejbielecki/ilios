// The top of Notifications: one sentence, then the routing picture (what happens -> which policy -> which channel).
// The tables below stay the place for bulk work and the delivery log. Clicking a policy or a channel in the picture
// selects it (`?sel=policy:<id>` / `?sel=channel:<id>`): its detail appears beside the picture from 2200 px of
// content, under it otherwise, with the buttons that open the stage 1 edit dialogs.

import { useMemo, useRef, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import { Pencil, Plus, X } from 'lucide-react';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { ChannelKind, ListResponse, NotificationChannel, NotificationDelivery, NotificationPolicy, Page } from '../../api/types';
import { Badge, Button, EmptyState, IconButton, KeyValue, Panel } from '../../components/ui';
import { Time } from '../../components/badges';
import { FlowDiagram } from '../../components/FlowDiagram';
import { Summary } from '../../components/Summary';
import { useSystems } from '../../components/filters';
import { humanize } from '../../lib/format';
import { useElementWidth } from '../../lib/useElementWidth';
import { activePoliciesByChannel, describeThrottle, policyScope, triggerLabel, useLastFailures } from './notify';
import { buildRoutingGraph, channelState, channelStateWords, FLOW_COLUMNS, routingSummary, severityWords } from './routingGraph';

/** Content width (px) from which the selected item / delivery log sits beside the picture. */
export const SIDE_BY_SIDE_MIN = 2200;

export type Selection = { kind: 'policy' | 'channel'; id: string } | null;

export function parseSelection(raw: string): Selection {
  const m = /^(policy|channel):(.+)$/.exec(raw);
  return m ? { kind: m[1] as 'policy' | 'channel', id: m[2]! } : null;
}

interface Props {
  /** The page guide: shown right under the sentence. */
  guide?: ReactNode;
  canWrite: boolean;
  /** Raw `sel` URL value. */
  sel: string;
  onSelect: (sel: string) => void;
  onNewChannel: () => void;
  onNewPolicy: () => void;
  onEditPolicy: (p: NotificationPolicy) => void;
  onEditChannel: (c: NotificationChannel) => void;
}

function PolicyDetail({ p, channels, sysName, canWrite, onEdit }: { p: NotificationPolicy; channels: NotificationChannel[]; sysName: (id: string) => string; canWrite: boolean; onEdit: () => void }) {
  const sc = policyScope(p, sysName);
  const th = describeThrottle(p.throttle_max, p.throttle_window_secs, p.dedup_window_secs);
  const names = (p.channel_ids ?? []).map((id) => channels.find((c) => c.id === id)?.name ?? id.slice(0, 8));
  return (
    <>
      <KeyValue
        items={[
          ['State', p.enabled ? <Badge tone="good">On</Badge> : <Badge tone="muted">Off</Badge>],
          ['When', (p.triggers ?? []).map(triggerLabel).join(', ') || null],
          ['Severity', severityWords(p.min_severity)],
          ['Scope', <span title={sc.title} key="s">{sc.text}</span>],
          ['Sends to', names.length ? names.join(', ') : <span className="muted">no channel</span>],
          ['Limits', th.text],
        ]}
      />
      {canWrite ? (
        <div className="row" style={{ marginTop: 10 }}>
          <Button size="sm" icon={<Pencil size={13} />} onClick={onEdit}>
            Edit policy
          </Button>
        </div>
      ) : null}
    </>
  );
}

function ChannelDetail({
  c,
  policies,
  kindLabel,
  canWrite,
  onEdit,
  failedAt,
}: {
  failedAt?: string;
  c: NotificationChannel;
  policies: NotificationPolicy[];
  kindLabel: string;
  canWrite: boolean;
  onEdit: () => void;
}) {
  const used = activePoliciesByChannel(policies).get(c.id) ?? [];
  const st = channelState(c);
  return (
    <>
      <KeyValue
        items={[
          ['Type', kindLabel],
          ['State', <Badge key="st" tone={st === 'ok' ? 'good' : st === 'failed' ? 'bad' : 'muted'}>{channelStateWords(c)}</Badge>],
          ['Used by', used.length ? used.map((p) => p.name).join(', ') : <span className="muted">no active policy</span>],
          ['Last test', c.last_test_at ? <span key="t"><Time value={c.last_test_at} /> · {c.last_test_ok ? 'ok' : 'failed'}</span> : null],
          ['Last delivered', c.last_sent_at ? <Time value={c.last_sent_at} key="ls" /> : 'never'],
          ['Last failure', failedAt ? <Time value={failedAt} key="lf" /> : null],
        ]}
      />
      {canWrite ? (
        <div className="row" style={{ marginTop: 10 }}>
          <Button size="sm" icon={<Pencil size={13} />} onClick={onEdit}>
            Edit channel
          </Button>
        </div>
      ) : null}
    </>
  );
}

/** The newest few deliveries: shown beside the picture on very wide screens while nothing is selected. */
function RecentDeliveries() {
  const q = useApiQuery<Page<NotificationDelivery>>('/notifications/deliveries', { limit: 8 });
  const rows = q.data?.items ?? [];
  return (
    <Panel title="Latest deliveries">
      {q.data === undefined ? (
        <p className="small muted" style={{ margin: 0 }}>Loading…</p>
      ) : rows.length === 0 ? (
        <p className="small muted" style={{ margin: 0 }}>Nothing has been delivered yet.</p>
      ) : (
        <ul className="notif-recent" role="list">
          {rows.map((d) => (
            <li key={d.id}>
              <Badge tone={d.status === 'sent' ? 'good' : d.status === 'failed' ? 'bad' : d.status === 'throttled' ? 'warn' : 'muted'}>{humanize(d.status)}</Badge>
              <span className="notif-recent-what">
                {triggerLabel(d.trigger)} <span className="muted">to</span> {d.channel_name || '—'}
              </span>
              <Time value={d.ts} />
            </li>
          ))}
        </ul>
      )}
      <p className="small muted" style={{ margin: '8px 0 0' }}>
        <Link to="?tab=deliveries">Open the full delivery log</Link>
      </p>
    </Panel>
  );
}

export function RoutingOverview({ guide, canWrite, sel, onSelect, onNewChannel, onNewPolicy, onEditPolicy, onEditChannel }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const width = useElementWidth(ref);
  const sideBySide = width !== null && width >= SIDE_BY_SIDE_MIN;
  const location = useLocation();
  const policiesQ = useApiQuery<ListResponse<NotificationPolicy>>('/notifications/policies', { limit: 500 });
  const channelsQ = useApiQuery<ListResponse<NotificationChannel>>('/notifications/channels', { limit: 500 });
  const kindsQ = useApiQuery<ListResponse<ChannelKind>>('/notifications/channel-kinds', undefined, { staleTime: Infinity });
  const failures = useLastFailures();
  const { systems } = useSystems();
  const policies = useMemo(() => asItems(policiesQ.data), [policiesQ.data]);
  const channels = useMemo(() => asItems(channelsQ.data), [channelsQ.data]);
  const kinds = asItems(kindsQ.data);
  const sysName = (id: string) => systems.find((s) => s.id === id)?.name ?? id.slice(0, 8);
  const kindLabel = (k: string) => kinds.find((x) => x.kind === k)?.label ?? k;

  const href = (kind: 'policy' | 'channel', id: string) => {
    const next = new URLSearchParams(location.search);
    next.set('sel', `${kind}:${id}`);
    return `?${next.toString()}`;
  };
  const graph = useMemo(
    () => buildRoutingGraph(policies, channels, { sysName, kindLabel, href }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [policies, channels, systems, kinds, location.search],
  );

  // the picture needs both lists; on an error the tabs below show it. The measured box stays mounted meanwhile.
  if (!policiesQ.data || !channelsQ.data) return (
      <div className="stack notif-top" ref={ref}>
        {null}
        {guide}
      </div>
    );

  const summary = routingSummary(policies, channels);
  const empty = policies.length === 0 && channels.length === 0;
  const selection = parseSelection(sel);
  const selPolicy = selection?.kind === 'policy' ? policies.find((p) => p.id === selection.id) : undefined;
  const selChannel = selection?.kind === 'channel' ? channels.find((c) => c.id === selection.id) : undefined;
  const hasDetail = !!(selPolicy || selChannel);

  const detail = hasDetail ? (
    <Panel
      title={selPolicy ? `Policy: ${selPolicy.name}` : `Channel: ${selChannel!.name}`}
      actions={
        <IconButton label="Close details" onClick={() => onSelect('')}>
          <X size={14} />
        </IconButton>
      }
    >
      {selPolicy ? (
        <PolicyDetail p={selPolicy} channels={channels} sysName={sysName} canWrite={canWrite} onEdit={() => onEditPolicy(selPolicy)} />
      ) : (
        <ChannelDetail c={selChannel!} policies={policies} failedAt={failures.get(selChannel!.id)} kindLabel={kindLabel(selChannel!.kind)} canWrite={canWrite} onEdit={() => onEditChannel(selChannel!)} />
      )}
    </Panel>
  ) : null;

  return (
    <div className="stack notif-top" ref={ref}>
      <Summary
        tone={summary.tone}
        actions={
          canWrite && empty ? (
            <>
              <Button size="sm" icon={<Plus size={13} />} onClick={onNewChannel}>
                Add channel
              </Button>
              <Button size="sm" icon={<Plus size={13} />} onClick={onNewPolicy}>
                New policy
              </Button>
            </>
          ) : canWrite && summary.tone === 'warn' && policies.every((p) => !p.enabled) && channels.length > 0 ? (
            <Button size="sm" icon={<Plus size={13} />} onClick={onNewPolicy}>
              New policy
            </Button>
          ) : undefined
        }
      >
        {summary.text}
      </Summary>
      {guide}
      {empty ? (
        <EmptyState title="Nothing routes anywhere yet">A policy says when to tell someone; a channel says how. Add a channel first, then a policy that sends to it.</EmptyState>
      ) : (
        <div className={sideBySide ? 'notif-overview is-wide' : 'notif-overview'}>
          <div className="notif-overview-main">
            <Panel title="Who is told about what">
              <FlowDiagram label="Notification routing: events, policies and channels" layout="columns" columns={FLOW_COLUMNS} nodes={graph.nodes} edges={graph.edges} maxHeight={640} />
              {graph.hidden.policies > 0 || graph.hidden.channels > 0 ? (
                <p className="small muted" style={{ margin: '8px 0 0' }}>
                  Showing the first {policies.length - graph.hidden.policies} of {policies.length} policies and {channels.length - graph.hidden.channels} of {channels.length} channels (turned-on ones first). The tabs below list all of them.
                </p>
              ) : null}
              <p className="small muted" style={{ margin: '8px 0 0' }}>
                Dashed grey lines are turned off. Select a policy or a channel to see it and edit it.
              </p>
            </Panel>
            {!sideBySide ? detail : null}
          </div>
          {sideBySide ? <div className="notif-overview-side">{detail ?? <RecentDeliveries />}</div> : null}
        </div>
      )}
    </div>
  );
}
