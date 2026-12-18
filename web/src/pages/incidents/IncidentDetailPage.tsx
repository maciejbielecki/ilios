// Incident investigation view.

import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ArrowLeft, GitMerge, Gavel, Pencil } from 'lucide-react';
import { api, ApiError, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  INCIDENT_STATUSES,
  SEVERITIES,
  type DecisionKind,
  type Incident,
  type IncidentListItem,
  type ListResponse,
  type TimelineEntry,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { Markdown } from '../../components/Markdown';
import { ErrorPanel } from '../../components/QueryState';
import { AgentRef, SystemRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, Input, KeyValue, Modal, Mono, Panel, Select, Skeleton, Tags, Textarea } from '../../components/ui';
import { formatConfidence, formatNumber, humanize, incidentRef } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { AiPanel } from './AiPanel';
import { Detections, RelatedEvents } from './IncidentEvidence';
import { useAssignableUsers } from './IncidentsPage';
import { entryText, IncidentTimeline, sortTimeline } from './IncidentTimeline';
import { RemediationPanel } from './RemediationPanel';

const DECISIONS: { value: DecisionKind; label: string }[] = [
  { value: 'true_positive', label: 'True positive' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'benign', label: 'Benign (expected activity)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
  { value: 'escalate', label: 'Escalate' },
];

type IncidentPatch = Partial<Pick<Incident, 'status' | 'severity' | 'assignee_id' | 'title' | 'description' | 'tags' | 'resolution' | 'category'>>;

export default function IncidentDetailPage() {
  const { id = '' } = useParams();
  const q = useApiQuery<Incident>(`/incidents/${id}`, undefined, { placeholderData: undefined });
  const { can } = useAuth();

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
      <div className="split-wide">
        <div className="stack" style={{ minWidth: 0 }}>
          <Narrative inc={inc} />
          <AiPanel incident={inc} />
          <RelatedEvents incident={inc} />
          <Detections incident={inc} />
          {can('remediation:read') ? <RemediationPanel incident={inc} /> : null}
        </div>
        <div className="stack">
          {can('incidents:write') ? <DecisionPanel inc={inc} /> : null}
          <IncidentTimeline incidentId={inc.id} />
          {can('incidents:write') ? <MergePanel inc={inc} /> : null}
        </div>
      </div>
    </div>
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

/** Error of a PATCH, with the conflicting incident linked for 409 `live_incident_exists`. */
function PatchError({ error }: { error: ApiError }) {
  const other = error.code === 'live_incident_exists' && typeof error.details?.incident_id === 'string' ? error.details.incident_id : null;
  return (
    <div className="inline-error" role="alert">
      <strong>Not saved:</strong> {error.message}
      {other ? (
        <div className="small">
          The detections of this incident are tracked by <Link to={`/incidents/${other}`}>another live incident</Link>. Merge this incident into it
          instead of reopening.
        </div>
      ) : null}
    </div>
  );
}

function Header({ inc }: { inc: Incident }) {
  const { can, user } = useAuth();
  const users = useAssignableUsers();
  const patch = usePatch(inc);
  const [editing, setEditing] = useState(false);
  const writable = can('incidents:write');
  const sev = normalizeSeverity(inc.severity);

  const assigneeOptions = [
    ...(user ? [{ value: user.id, label: `Me (${user.display_name || user.username})` }] : []),
    ...users.filter((u) => u.id !== user?.id).map((u) => ({ value: u.id, label: u.display_name || u.username })),
  ];
  if (inc.assignee_id && !assigneeOptions.some((o) => o.value === inc.assignee_id)) {
    assigneeOptions.push({ value: inc.assignee_id, label: inc.assignee_name || inc.assignee_id.slice(0, 8) });
  }

  return (
    <section className={`panel sev-stripe-${sev}`} aria-label="Incident summary">
      <div className="panel-body stack">
        <div className="row-between" style={{ alignItems: 'flex-start' }}>
          <div className="stack-sm" style={{ minWidth: 0 }}>
            <div className="row">
              <Mono className="muted">{incidentRef(inc)}</Mono>
              <SeverityBadge value={inc.severity} />
              <IncidentStatusBadge status={inc.status} />
              <Badge tone="neutral" title="Confidence">
                confidence {formatConfidence(inc.confidence)}
              </Badge>
              <Badge tone="muted">source: {humanize(inc.source)}</Badge>
            </div>
            <h1 style={{ fontSize: 19, overflowWrap: 'anywhere' }}>{inc.title}</h1>
          </div>
          {writable ? (
            <Button icon={<Pencil size={14} />} onClick={() => setEditing(true)}>
              Edit details
            </Button>
          ) : null}
        </div>

        <div className="row" style={{ gap: 14, alignItems: 'flex-end' }}>
          <Field label="Status" htmlFor="inc-status">
            <Select
              id="inc-status"
              value={inc.status}
              disabled={!writable || patch.isPending}
              onChange={(e) => patch.mutate({ status: e.target.value as Incident['status'] })}
              options={INCIDENT_STATUSES.map((s) => ({ value: s, label: humanize(s) }))}
            />
          </Field>
          <Field label="Severity" htmlFor="inc-sev">
            <Select
              id="inc-sev"
              value={sev}
              disabled={!writable || patch.isPending}
              onChange={(e) => patch.mutate({ severity: e.target.value as Incident['severity'] })}
              options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))}
            />
          </Field>
          <Field label="Assignee" htmlFor="inc-assignee">
            <Select
              id="inc-assignee"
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

        <KeyValue
          cols={3}
          items={[
            ['System', <SystemRef id={inc.system_id} name={inc.system_name} />],
            ['Agent', inc.agent_id ? <AgentRef id={inc.agent_id} name={inc.agent_name} /> : null],
            ['OS', inc.os_family ? <OsBadge os={inc.os_family} /> : null],
            ['Host', inc.host ? <Mono>{inc.host}</Mono> : null],
            ['Category', inc.category ? humanize(inc.category) : null],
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
            ['Events / detections', <Mono>{`${formatNumber(inc.event_count)} / ${formatNumber(inc.detection_count)}`}</Mono>],
            ['First event', <Time value={inc.first_event_at} absolute />],
            ['Last event', <Time value={inc.last_event_at} absolute />],
            ['Opened', <Time value={inc.created_at} absolute />],
            ['Resolved', inc.resolved_at ? <Time value={inc.resolved_at} absolute /> : null],
            ['Closed', inc.closed_at ? <Time value={inc.closed_at} absolute /> : null],
            ['Resolution', inc.resolution || null],
          ]}
        />
      </div>
      {editing ? <EditModal inc={inc} onClose={() => setEditing(false)} /> : null}
    </section>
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
            {v ? <Markdown source={v} /> : <p className="muted small">Not provided.</p>}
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

function DecisionPanel({ inc }: { inc: Incident }) {
  const toast = useToast();
  const [decision, setDecision] = useState<DecisionKind | ''>('');
  const [note, setNote] = useState('');
  // same query key as IncidentTimeline, so both share one request
  const timeline = useApiQuery<ListResponse<TimelineEntry>>(`/incidents/${inc.id}/timeline`, { limit: 5000 }, { placeholderData: undefined });
  const past = sortTimeline(asItems(timeline.data)).filter((e) => e.kind === 'decision');
  const m = useApiMutation(() => api.post(`/incidents/${inc.id}/decisions`, { decision, note }), {
    invalidate: ['/incidents'],
    onSuccess: () => {
      toast.success('Decision recorded', 'A decision is recorded in the timeline; it does not change the status by itself.');
      setDecision('');
      setNote('');
    },
  });
  return (
    <Panel
      title={
        <span className="row" style={{ gap: 6 }}>
          <Gavel size={14} aria-hidden /> Administrative decision
        </span>
      }
    >
      <div className="stack-sm">
        {past.length ? (
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {past.map((e) => (
              <li key={e.id} className="small">
                <strong>{entryText(e) || humanize(String(e.data?.decision ?? 'decision'))}</strong>{' '}
                <span className="faint">
                  — {e.actor_name} · <Time value={e.ts} />
                </span>
              </li>
            ))}
          </ul>
        ) : null}
        <Field label="Decision" htmlFor="dec-kind">
          <Select id="dec-kind" value={decision} onChange={(e) => setDecision(e.target.value as DecisionKind)} placeholder="Select…" options={DECISIONS} />
        </Field>
        <Field label="Justification" htmlFor="dec-note" required>
          <Textarea id="dec-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <div className="form-actions">
          <Button variant="primary" loading={m.isPending} disabled={!decision || !note.trim()} onClick={() => m.mutate()}>
            Record decision
          </Button>
        </div>
        {m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

function MergePanel({ inc }: { inc: Incident }) {
  const toast = useToast();
  const navigate = useNavigate();
  const [target, setTarget] = useState('');
  const merged = isMerged(inc);
  const live = useApiQuery<ListResponse<IncidentListItem>>(
    merged ? null : '/incidents',
    { status: 'live', limit: 200, sort: 'last_event_at', order: 'desc' },
    { staleTime: 30_000 },
  );
  const candidates = asItems(live.data).filter((i) => i.id !== inc.id);
  const m = useApiMutation(() => api.post<Incident>(`/incidents/${inc.id}/merge`, { into_id: target }), {
    invalidate: ['/incidents', '/dashboard'],
    onSuccess: (dst) => {
      toast.success('Incidents merged', `${incidentRef(inc)} was merged into ${incidentRef(dst)}.`);
      navigate(`/incidents/${dst.id}`);
    },
  });
  const targetInc = candidates.find((c) => c.id === target);
  if (merged) return null;
  return (
    <Panel
      title={
        <span className="row" style={{ gap: 6 }}>
          <GitMerge size={14} aria-hidden /> Merge
        </span>
      }
    >
      <div className="stack-sm">
        <p className="muted small" style={{ margin: 0 }}>
          Merge this incident into another live incident. Its events, detections and history move to the target.
        </p>
        {live.isError ? (
          <ErrorPanel error={live.error} compact />
        ) : (
          <Field label="Target incident" htmlFor="merge-target">
            <Select
              id="merge-target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={live.isPending ? 'Loading…' : candidates.length ? 'Select…' : 'No other live incidents'}
              options={candidates.map((c) => ({ value: c.id, label: `${incidentRef(c)} · ${SEVERITY_LABEL[normalizeSeverity(c.severity)]} · ${c.title}` }))}
            />
          </Field>
        )}
        <div className="form-actions">
          <ConfirmButton
            title="Merge incidents"
            message={
              <>
                Merge <strong>{incidentRef(inc)}</strong> into <strong>{targetInc ? `${incidentRef(targetInc)} — ${targetInc.title}` : 'the selected incident'}</strong>? This
                cannot be undone.
              </>
            }
            confirmLabel="Merge"
            disabled={!target}
            loading={m.isPending}
            icon={<GitMerge size={14} />}
            onConfirm={() => m.mutateAsync()}
          >
            Merge…
          </ConfirmButton>
        </div>
        {m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Panel>
  );
}
