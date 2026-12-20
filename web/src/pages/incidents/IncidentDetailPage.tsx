// Incident investigation view.

import { useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { ArrowLeft, ArrowUpRight, CheckCircle2, GitMerge, Pencil, RotateCcw } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { INCIDENT_STATUSES, SEVERITIES, type Incident } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { Markdown } from '../../components/Markdown';
import { ErrorPanel } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Field, Input, KeyValue, Modal, Mono, Panel, Select, Skeleton, Tabs, Tags, Term, Textarea } from '../../components/ui';
import { formatConfidence, formatNumber, humanize, incidentRef } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import '../../styles/incident.css';
import { AiPanel } from './AiPanel';
import { AgentLink, SystemLink } from './EntityRef';
import { Detections, RelatedEvents } from './IncidentEvidence';
import { MergeModal } from './IncidentMerge';
import { useAssignableUsers } from './IncidentsPage';
import { IncidentTimeline, RecentActivity, useIncidentTimeline } from './IncidentTimeline';
import { groupTimeline } from './IncidentTimelineGroups';
import { OUTCOME_STATUS, TERMINAL_STATUSES } from './labels';
import { PatchError } from './PatchError';
import { RemediationPanel } from './RemediationPanel';
import { EscalateModal, ReopenModal, ResolveModal } from './ResolveModal';

type IncidentPatch = Partial<Pick<Incident, 'status' | 'severity' | 'assignee_id' | 'title' | 'description' | 'tags' | 'resolution' | 'category'>>;

export default function IncidentDetailPage() {
  const { id = '' } = useParams();
  const q = useApiQuery<Incident>(`/incidents/${id}`, undefined, { placeholderData: undefined });

  if (q.isError) {
    return (
      <div className="stack">
        <BackLink />
        <ErrorPanel error={q.error} onRetry={() => void q.refetch()} />
      </div>
    );
  }
  if (!q.data) return <Skeleton rows={12} />;
  const inc = q.data;

  return (
    <div className="stack">
      <BackLink />
      <Header inc={inc} />
      <Sections inc={inc} />
    </div>
  );
}

const TABS = ['summary', 'evidence', 'timeline'] as const;

function Sections({ inc }: { inc: Incident }) {
  const { can } = useAuth();
  const [f, setF] = useUrlState({ tab: 'summary' });
  const timeline = useIncidentTimeline(inc.id);
  const tab = (TABS as readonly string[]).includes(f.tab) ? f.tab : 'summary';
  // grouped entries, the same number the Summary link and the Timeline panel show
  const timelineCount = timeline.data ? groupTimeline(asItems(timeline.data)).length : null;
  return (
    <Tabs
      value={tab}
      onValueChange={(v) => setF({ tab: v })}
      tabs={[
        {
          value: 'summary',
          label: 'Summary',
          content: (
            <div className="stack incident-summary">
              <Narrative inc={inc} />
              <AiPanel incident={inc} />
              {can('remediation:read') ? <RemediationPanel incident={inc} /> : null}
              <RecentActivity incidentId={inc.id} incident={inc} onShowAll={() => setF({ tab: 'timeline' })} />
            </div>
          ),
        },
        {
          value: 'evidence',
          label: `Evidence (${formatNumber(inc.event_count)} events, ${formatNumber(inc.detection_count)} detections)`,
          content: (
            <div className="stack">
              <RelatedEvents incident={inc} />
              <Detections incident={inc} />
            </div>
          ),
        },
        {
          value: 'timeline',
          label: timelineCount === null ? 'Timeline' : `Timeline (${formatNumber(timelineCount)})`,
          content: <IncidentTimeline incidentId={inc.id} incident={inc} />,
        },
      ]}
    />
  );
}

function BackLink() {
  return (
    <Link to="/incidents" className="row small" style={{ gap: 4 }}>
      <ArrowLeft size={14} aria-hidden /> Incidents
    </Link>
  );
}

function usePatch(inc: Incident) {
  const toast = useToast();
  return useApiMutation((patch: IncidentPatch) => api.patch<Incident>(`/incidents/${inc.id}`, patch), {
    invalidate: ['/incidents', '/dashboard'],
    onSuccess: () => toast.success('Incident updated'),
  });
}

/** True when the incident was closed by a merge (`resolution = "Merged into INC-…"`). */
export function isMerged(inc: Pick<Incident, 'status' | 'resolution'>): boolean {
  return inc.status === 'closed' && inc.resolution.startsWith('Merged into ');
}

function Header({ inc }: { inc: Incident }) {
  const { can, user } = useAuth();
  const users = useAssignableUsers();
  const patch = usePatch(inc);
  const [editing, setEditing] = useState(false);
  const [showMore, setShowMore] = useState(false);
  const [dialog, setDialog] = useState<'resolve' | 'escalate' | 'merge' | 'reopen' | null>(null);
  // set when the Resolve dialog was opened from the Status select
  const [forcedStatus, setForcedStatus] = useState<Incident['status'] | undefined>(undefined);
  const writable = can('incidents:write');
  const merged = isMerged(inc);
  const finished = TERMINAL_STATUSES.includes(inc.status);
  const agentEvents = inc.agent_id ? `/logs?agent=${encodeURIComponent(inc.agent_id)}` : null;

  function openResolve(status?: Incident['status']) {
    setForcedStatus(status);
    setDialog('resolve');
  }
  function changeStatus(status: Incident['status']) {
    // closing statuses go through the Resolve flow, so a status never changes without a justification
    if (Object.values(OUTCOME_STATUS).includes(status)) openResolve(status);
    else patch.mutate({ status });
  }
  const sev = normalizeSeverity(inc.severity);

  const assigneeOptions = [
    ...(user ? [{ value: user.id, label: `Me (${user.display_name || user.username})` }] : []),
    ...users.filter((u) => u.id !== user?.id).map((u) => ({ value: u.id, label: u.display_name || u.username })),
  ];
  if (inc.assignee_id && !assigneeOptions.some((o) => o.value === inc.assignee_id)) {
    assigneeOptions.push({ value: inc.assignee_id, label: inc.assignee_name || inc.assignee_id.slice(0, 8) });
  }

  // what the operator reads first; empty facts are left out
  const facts: [ReactNode, ReactNode][] = [
    ['System', <SystemLink id={inc.system_id} name={inc.system_name} />],
    [
      'Agent',
      inc.agent_id ? (
        <span className="row" style={{ gap: 8 }}>
          <AgentLink id={inc.agent_id} name={inc.agent_name} host={inc.host} />
          {agentEvents ? (
            <Link to={agentEvents} className="small">
              Events
            </Link>
          ) : null}
        </span>
      ) : null,
    ],
    // the OS badge sits in front of the host name: one fact instead of two
    [
      inc.host || !inc.os_family ? 'Host' : 'OS',
      inc.host || inc.os_family ? (
        <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
          {inc.os_family ? <OsBadge os={inc.os_family} /> : null}
          {inc.host ? agentEvents ? <Link to={agentEvents} title="Events of this agent"><Mono>{inc.host}</Mono></Link> : <Mono>{inc.host}</Mono> : null}
        </span>
      ) : null,
    ],
    [
      'Rule',
      inc.rule_id ? (
        inc.rule && inc.rule.name === null ? (
          <span title="The rule no longer exists">
            <Mono>{inc.rule_id}</Mono> <span className="faint small">(deleted)</span>
          </span>
        ) : (
          <Link to={`/rules/${encodeURIComponent(inc.rule_id)}`}>{inc.rule?.name ?? inc.rule_id}</Link>
        )
      ) : null,
    ],
    ['MITRE ATT&CK', inc.mitre?.length ? <Tags tags={inc.mitre} /> : null],
    ['Tags', inc.tags?.length ? <Tags tags={inc.tags} /> : null],
  ];
  if (inc.resolved_at) facts.push(['Resolved', <Time value={inc.resolved_at} absolute />]);
  if (inc.closed_at) facts.push(['Closed', <Time value={inc.closed_at} absolute />]);
  // a reopened incident keeps its old resolution text: say so, and mute it
  if (inc.resolution) {
    facts.push(finished || merged ? ['Resolution', inc.resolution] : ['Previous resolution', <span className="muted prev-resolution">{inc.resolution}</span>]);
  }
  const visibleFacts = facts.filter(([, v]) => v !== null);
  // rarely needed: behind "More details"
  const moreFacts: [ReactNode, ReactNode][] = [
    ['Category', inc.category ? humanize(inc.category) : null],
    ['Events / detections', <Mono>{`${formatNumber(inc.event_count)} / ${formatNumber(inc.detection_count)}`}</Mono>],
    ['First event', <Time value={inc.first_event_at} absolute />],
    ['Last event', <Time value={inc.last_event_at} absolute />],
    ['Opened', <Time value={inc.created_at} absolute />],
    ['Group key', inc.group_key ? <Mono>{inc.group_key}</Mono> : null],
    ['Incident id', <Mono>{inc.id}</Mono>],
  ];

  return (
    <section className={`panel sev-stripe-${sev}`} aria-label="Incident summary">
      <div className="panel-body stack incident-head">
        <div className="row-between" style={{ alignItems: 'flex-start' }}>
          <div className="stack-sm" style={{ minWidth: 0 }}>
            <div className="row">
              <Mono className="muted">{incidentRef(inc)}</Mono>
              <SeverityBadge value={inc.severity} />
              <IncidentStatusBadge status={inc.status} />
              <Badge tone="neutral">
                <Term help="How sure the detection rule is that this activity is malicious.">Rule confidence</Term> {formatConfidence(inc.confidence)}
              </Badge>
              <Badge tone="muted">source: {humanize(inc.source)}</Badge>
              <span className="faint small incident-age">
                Opened <Time value={inc.created_at} /> · last event <Time value={inc.last_event_at} />
              </span>
            </div>
            <h1 style={{ fontSize: 19, overflowWrap: 'anywhere' }}>{inc.title}</h1>
          </div>
          {writable ? (
            <div className="row incident-actions">
              {!merged && finished ? (
                <Button variant="primary" icon={<RotateCcw size={14} />} onClick={() => setDialog('reopen')}>
                  Reopen
                </Button>
              ) : null}
              {!merged && !finished ? (
                <Button variant="primary" icon={<CheckCircle2 size={14} />} onClick={() => openResolve()}>
                  Resolve…
                </Button>
              ) : null}
              {!merged && !finished ? (
                <Button icon={<ArrowUpRight size={14} />} onClick={() => setDialog('escalate')}>
                  Escalate…
                </Button>
              ) : null}
              {!merged ? (
                <Button icon={<GitMerge size={14} />} onClick={() => setDialog('merge')}>
                  Merge…
                </Button>
              ) : null}
              <Button variant="ghost" icon={<Pencil size={14} />} onClick={() => setEditing(true)}>
                Edit details
              </Button>
            </div>
          ) : null}
        </div>

        <div className="row incident-controls">
          <Field label="Status" htmlFor="inc-status">
            <Select
              id="inc-status"
              aria-label="Status"
              value={inc.status}
              disabled={!writable || patch.isPending}
              onChange={(e) => changeStatus(e.target.value as Incident['status'])}
              options={INCIDENT_STATUSES.map((s) => ({ value: s, label: humanize(s) }))}
            />
          </Field>
          <Field label="Severity" htmlFor="inc-sev">
            <Select
              id="inc-sev"
              aria-label="Severity"
              value={sev}
              disabled={!writable || patch.isPending}
              onChange={(e) => patch.mutate({ severity: e.target.value as Incident['severity'] })}
              options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))}
            />
          </Field>
          <Field label="Assignee" htmlFor="inc-assignee">
            <Select
              id="inc-assignee"
              aria-label="Assignee"
              value={inc.assignee_id ?? ''}
              disabled={!writable || patch.isPending}
              placeholder="Unassigned"
              onChange={(e) => patch.mutate({ assignee_id: e.target.value || null })}
              options={assigneeOptions}
            />
          </Field>
        </div>
        {patch.error ? <PatchError error={patch.error} /> : null}
        {isMerged(inc) ? (
          <div className="banner banner-info">
            {inc.resolution}. Its detections and events now belong to the target incident.
          </div>
        ) : null}

        <KeyValue cols={3} items={visibleFacts} />
        <div>
          <button type="button" className="link-button small" aria-expanded={showMore} onClick={() => setShowMore((o) => !o)}>
            {showMore ? 'Fewer details' : 'More details'}
          </button>
          {showMore ? <KeyValue cols={3} items={moreFacts} /> : null}
        </div>
      </div>
      {editing ? <EditModal inc={inc} onClose={() => setEditing(false)} /> : null}
      {dialog === 'resolve' ? <ResolveModal inc={inc} status={forcedStatus} onClose={() => setDialog(null)} /> : null}
      {dialog === 'reopen' ? <ReopenModal inc={inc} onClose={() => setDialog(null)} /> : null}
      {dialog === 'escalate' ? <EscalateModal inc={inc} onClose={() => setDialog(null)} /> : null}
      {dialog === 'merge' ? <MergeModal inc={inc} onClose={() => setDialog(null)} /> : null}
    </section>
  );
}

/** First paragraph of a Markdown text; the rest sits behind "Show more" so the Summary stays short. */
function ClippedMarkdown({ source }: { source: string }) {
  const [open, setOpen] = useState(false);
  const parts = source.trim().split(/\n\s*\n/);
  const rest = parts.slice(1).join('\n\n').trim();
  return (
    <>
      <Markdown source={open || !rest ? source : (parts[0] ?? source)} />
      {rest ? (
        <button type="button" className="link-button small" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
          {open ? 'Show less' : 'Show more'}
        </button>
      ) : null}
    </>
  );
}

function Narrative({ inc }: { inc: Incident }) {
  const blocks: [string, string][] = [
    ['Description', inc.description],
    ['Potential impact', inc.potential_impact],
    ['Recommended response', inc.recommended_response],
  ];
  return (
    <Panel title="Assessment">
      <div className="grid-3">
        {blocks.map(([t, v]) => (
          <div key={t}>
            <div className="section-title">{t}</div>
            {v ? <ClippedMarkdown source={v} /> : <p className="muted small">Not provided.</p>}
          </div>
        ))}
      </div>
    </Panel>
  );
}

function EditModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const toast = useToast();
  const [form, setForm] = useState({
    title: inc.title,
    description: inc.description ?? '',
    category: inc.category ?? '',
    tags: (inc.tags ?? []).join(', '),
    resolution: inc.resolution ?? '',
  });
  const m = useApiMutation(
    () =>
      api.patch(`/incidents/${inc.id}`, {
        title: form.title,
        description: form.description,
        category: form.category,
        tags: form.tags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        resolution: form.resolution,
      }),
    {
      invalidate: ['/incidents'],
      onSuccess: () => {
        toast.success('Incident updated');
        onClose();
      },
    },
  );
  const fe = m.error?.fieldErrors() ?? {};
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Edit ${incidentRef(inc)}`}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!form.title.trim()} onClick={() => m.mutate()}>
            Save
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Title" htmlFor="ie-title" className="full" required error={fe.title}>
          <Input id="ie-title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
        </Field>
        <Field label="Category" htmlFor="ie-cat" error={fe.category}>
          <Input id="ie-cat" mono value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
        </Field>
        <Field label="Tags" htmlFor="ie-tags" hint="Comma separated" error={fe.tags}>
          <Input id="ie-tags" mono value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} />
        </Field>
        <Field label="Description" htmlFor="ie-desc" className="full" error={fe.description}>
          <Textarea id="ie-desc" rows={5} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
        <Field label="Resolution" htmlFor="ie-res" className="full" hint="Summary of how the incident was resolved" error={fe.resolution}>
          <Textarea id="ie-res" rows={3} value={form.resolution} onChange={(e) => setForm({ ...form, resolution: e.target.value })} />
        </Field>
      </div>
      {m.error ? <div className="inline-error" style={{ marginTop: 12 }}>{m.error.message}</div> : null}
    </Modal>
  );
}
