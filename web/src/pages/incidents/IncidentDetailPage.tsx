// Incident investigation view.

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { ArrowLeft, ArrowUpRight, BellOff, CheckCircle2, GitMerge, Pencil, RotateCcw } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { INCIDENT_STATUSES, SEVERITIES, type DetectionRule, type Incident } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { IncidentStatusBadge, SeverityBadge, Time } from '../../components/badges';
import { Markdown } from '../../components/Markdown';
import { ErrorPanel } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { scrollIntoViewWhenStable } from '../../lib/scrollIntoViewWhenStable';
import { Summary } from '../../components/Summary';
import { incidentSentence, incidentTone } from './listModel';
import { Badge, Button, Field, Input, Modal, Mono, Panel, Select, Skeleton, Tabs, Term, Textarea } from '../../components/ui';
import { useElementWidth } from '../../lib/useElementWidth';
import { formatConfidence, formatNumber, humanize, incidentRef } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import '../../styles/incident.css';
import { AiPanel } from './AiPanel';
import { IncidentFacts } from './IncidentFacts';
import { IncidentLifecycle, type LifecycleTarget } from './IncidentLifecycle';
import { IncidentStory, ProcessTreePanel, StoryGraphPanel, useStory } from './IncidentStory';
import { Detections, RelatedEvents } from './IncidentEvidence';
import { MergeModal } from './IncidentMerge';
import { useAssignableUsers } from './IncidentsPage';
import { CommentBox, IncidentTimeline, RecentActivity, useIncidentTimeline } from './IncidentTimeline';
import { groupTimeline } from './IncidentTimelineGroups';
import { isMerged, offersQuiet, OUTCOME_STATUS, TERMINAL_STATUSES } from './labels';
import { PatchError } from './PatchError';
import { QuietModal } from './QuietModal';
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
  return <IncidentView inc={q.data} />;
}

const TABS = ['summary', 'evidence', 'timeline'] as const;
const GUIDE = 'page-incident';

/** 1 = tabs, 2 = summary + rail, 3 = three columns; decided by the page's own width. */
export type LayoutMode = 1 | 2 | 3;
export const TWO_COLUMNS_FROM = 1560;
export const THREE_COLUMNS_FROM = 2200;
const HYSTERESIS = 24;

export function layoutFor(width: number | null, prev: LayoutMode = 1): LayoutMode {
  if (width === null) return 1;
  // the margin is only on the way down: the taller layout may add a scrollbar and take a few px from the width,
  // and a 1920 px screen with the sidebar open gives the page only about 1617 px
  const up = (t: number, mode: LayoutMode, at: LayoutMode) => (mode >= at ? width >= t - HYSTERESIS : width >= t);
  if (up(THREE_COLUMNS_FROM, prev, 3)) return 3;
  if (up(TWO_COLUMNS_FROM, prev, 2)) return 2;
  return 1;
}

/** Scrolls to a section and focuses it; keeps correcting while the page above it is still growing (graph, tree, tables load late). */
function scrollToId(id: string): () => void {
  const el = document.getElementById(id);
  if (!el) return () => undefined;
  const cancel = scrollIntoViewWhenStable(el, { timeout: 2500 });
  el.focus?.({ preventScroll: true });
  return cancel;
}

function IncidentView({ inc }: { inc: Incident }) {
  const ref = useRef<HTMLDivElement>(null);
  const width = useElementWidth(ref);
  const [mode, setMode] = useState<LayoutMode>(1);
  const next = layoutFor(width, mode);
  if (next !== mode) setMode(next);
  const [f, setF] = useUrlState({ tab: 'summary' });
  const tab = (TABS as readonly string[]).includes(f.tab) ? f.tab : 'summary';

  // a deep link (?tab=evidence) on a wide screen: the column is on screen already, so bring it into view
  useEffect(() => {
    if (mode === 1) return;
    const id = tab === 'evidence' ? 'incident-col-evidence' : tab === 'timeline' ? 'incident-col-timeline' : null;
    if (id) return scrollToId(id);
  }, [mode, tab]);
  const story = useStory(inc);

  const goTo = useCallback(
    (t: LifecycleTarget) => {
      const id = t === 'ai' ? 'incident-ai' : 'incident-remediation';
      if (mode === 1 && tab !== 'summary') setF({ tab: 'summary' });
      setTimeout(() => scrollToId(id), 60);
    },
    [mode, tab, setF],
  );

  return (
    <div className="stack incident-view" ref={ref} data-layout={mode}>
      <div className="row-between">
        <BackLink />
        <PageGuideTrigger id={GUIDE} label="How to read this page" />
      </div>
      <PageGuide id={GUIDE} title="How to read an incident">
        <p>
          An incident is one problem ILIOS found, with everything that belongs to it. Read the page from the top: the progress bar says where it stands and what you should do
          next, the story explains what happened in words and as a picture, the evidence is the raw material, and the timeline records who did what.
        </p>
        <details className="inc-guide-more">
          <summary>Show more</summary>
          <FlowDiagram
            label="How to read an incident page"
            layout="pipeline"
            nodes={[
              { id: 'p', label: 'Progress', sublabel: 'where it stands, what is next' },
              { id: 's', label: 'Story', sublabel: 'what happened, in words and a picture' },
              { id: 'e', label: 'Evidence', sublabel: 'the events and detections behind it' },
              { id: 't', label: 'History', sublabel: 'who did what, and when' },
            ]}
          />
        </details>
      </PageGuide>
      {mode === 3 && (story.pending || story.graph) ? (
        <div className="inc-top">
          <Header inc={inc} railFacts={false} onGoTo={goTo} />
          <StoryGraphPanel story={story} maxHeight={420} />
        </div>
      ) : (
        <Header inc={inc} railFacts={mode === 2} onGoTo={goTo} />
      )}
      <Sections inc={inc} mode={mode} tab={tab} story={story} setTab={(t) => setF({ tab: t })} />
    </div>
  );
}

/** Words first: the assessment and the AI explanation. */
function WordsBlocks({ inc }: { inc: Incident }) {
  return (
    <>
      <Narrative inc={inc} />
      <div id="incident-ai" tabIndex={-1} className="inc-anchor">
        <AiPanel incident={inc} />
      </div>
    </>
  );
}

function ActionsBlock({ inc }: { inc: Incident }) {
  const { can } = useAuth();
  if (!can('remediation:read')) return null;
  return (
    <div id="incident-remediation" tabIndex={-1} className="inc-anchor">
      <RemediationPanel incident={inc} />
    </div>
  );
}

function StoryBlocks({ inc }: { inc: Incident }) {
  return (
    <>
      <WordsBlocks inc={inc} />
      <IncidentStory incident={inc} />
      <ActionsBlock inc={inc} />
    </>
  );
}

function Column({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section id={id} tabIndex={-1} aria-label={title} className="inc-col stack">
      <h2 className="inc-col-title">{title}</h2>
      {children}
    </section>
  );
}

function Sections({ inc, mode, tab, story, setTab }: { inc: Incident; mode: LayoutMode; tab: string; story: ReturnType<typeof useStory>; setTab: (t: string) => void }) {
  const timeline = useIncidentTimeline(inc.id);
  // grouped entries, the same number the Summary link and the Timeline panel show
  const timelineCount = timeline.data ? groupTimeline(asItems(timeline.data)).length : null;
  const evidenceLabel = `Evidence (${formatNumber(inc.event_count)} events, ${formatNumber(inc.detection_count)} detections)`;
  const timelineLabel = timelineCount === null ? 'Timeline' : `Timeline (${formatNumber(timelineCount)})`;

  // wide pages: the picture and the actions need the whole width, so they are rows above the columns,
  // and the columns below hold text and tables of comparable length
  if (mode === 3) {
    return (
      <div className="stack inc-wide">
        <div className="inc-cols inc-cols-3">
          <Column id="incident-col-summary" title="Summary">
            <div className="stack incident-summary">
              <WordsBlocks inc={inc} />
              <ActionsBlock inc={inc} />
            </div>
          </Column>
          <Column id="incident-col-evidence" title={evidenceLabel}>
            <ProcessTreePanel story={story} />
            <RelatedEvents incident={inc} compact />
            <Detections incident={inc} compact />
          </Column>
          <Column id="incident-col-timeline" title={timelineLabel}>
            <CommentBox incidentId={inc.id} />
            <IncidentTimeline incidentId={inc.id} incident={inc} />
          </Column>
        </div>
      </div>
    );
  }
  if (mode === 2) {
    return (
      <div className="stack inc-wide">
        <StoryGraphPanel story={story} maxHeight={240} />
        <div className="inc-cols inc-cols-2">
          <div className="inc-main stack">
            <Column id="incident-col-summary" title="Summary">
              <div className="stack incident-summary">
                <WordsBlocks inc={inc} />
                <ActionsBlock inc={inc} />
              </div>
            </Column>
            <Column id="incident-col-evidence" title={evidenceLabel}>
              <RelatedEvents incident={inc} />
              <Detections incident={inc} />
            </Column>
          </div>
          <aside className="inc-rail stack" aria-label="Facts and timeline">
            <Panel title="Facts">
              <div className="stack-sm">
                <IncidentFacts inc={inc} cols={1} />
              </div>
            </Panel>
            <ProcessTreePanel story={story} />
            <Column id="incident-col-timeline" title={timelineLabel}>
              <CommentBox incidentId={inc.id} />
              <IncidentTimeline incidentId={inc.id} incident={inc} />
            </Column>
          </aside>
        </div>
      </div>
    );
  }
  return (
    <Tabs
      value={tab}
      onValueChange={setTab}
      tabs={[
        {
          value: 'summary',
          label: 'Summary',
          content: (
            <div className="stack incident-summary">
              <StoryBlocks inc={inc} />
              <RecentActivity incidentId={inc.id} incident={inc} onShowAll={() => setTab('timeline')} />
            </div>
          ),
        },
        {
          value: 'evidence',
          label: evidenceLabel,
          content: (
            <div className="stack">
              <RelatedEvents incident={inc} />
              <Detections incident={inc} />
            </div>
          ),
        },
        { value: 'timeline', label: timelineLabel, content: <IncidentTimeline incidentId={inc.id} incident={inc} /> },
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

export { isMerged };

function Header({ inc, railFacts, onGoTo }: { inc: Incident; railFacts: boolean; onGoTo: (t: LifecycleTarget) => void }) {
  const { can, user } = useAuth();
  const users = useAssignableUsers();
  const patch = usePatch(inc);
  const [editing, setEditing] = useState(false);
  const [dialog, setDialog] = useState<'resolve' | 'escalate' | 'merge' | 'reopen' | 'quiet' | null>(null);
  // set when the Resolve dialog was opened from the Status select
  const [forcedStatus, setForcedStatus] = useState<Incident['status'] | undefined>(undefined);
  const writable = can('incidents:write');
  const merged = isMerged(inc);
  const finished = TERMINAL_STATUSES.includes(inc.status);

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
                  Mark for review…
                </Button>
              ) : null}
              {!merged ? (
                <Button icon={<GitMerge size={14} />} onClick={() => setDialog('merge')}>
                  Merge…
                </Button>
              ) : null}
              {!merged ? (
                <Button icon={<BellOff size={14} />} onClick={() => setDialog('quiet')}>
                  Don’t alert again…
                </Button>
              ) : null}
              <Button variant="ghost" icon={<Pencil size={14} />} onClick={() => setEditing(true)}>
                Edit details
              </Button>
            </div>
          ) : null}
        </div>

        <Summary tone={incidentTone(inc)}>{incidentSentence(inc)}</Summary>
        <IncidentLifecycle incident={inc} onDecide={() => openResolve()} onEscalate={() => setDialog('escalate')} onGoTo={onGoTo} />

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

        {railFacts ? null : <IncidentFacts inc={inc} cols={3} />}
      </div>
      {editing ? <EditModal inc={inc} onClose={() => setEditing(false)} /> : null}
      {dialog === 'resolve' ? <ResolveModal inc={inc} status={forcedStatus} onClose={() => setDialog(null)} onResolved={(o) => offersQuiet(o) && setDialog('quiet')} /> : null}
      {dialog === 'quiet' ? <QuietModal inc={inc} onClose={() => setDialog(null)} /> : null}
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

/** The harmless causes its author wrote into the rule (`false_positives`). */
export function harmlessCauses(rule: Pick<DetectionRule, 'definition'> | undefined): string[] {
  const v = rule?.definition?.false_positives;
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : [];
}

/** Three questions in the order a non-specialist asks them, answered from what the rule says. */
function Narrative({ inc }: { inc: Incident }) {
  const { can } = useAuth();
  // a rule that no longer exists has no name; asking for it would only answer 404
  const known = inc.rule_id && inc.rule?.name && can('rules:read');
  const rule = useApiQuery<DetectionRule>(known ? `/rules/${encodeURIComponent(inc.rule_id as string)}` : null, undefined, { placeholderData: undefined, staleTime: 60_000 });
  const causes = harmlessCauses(rule.data);
  const meaning = rule.data?.description?.trim();
  return (
    <Panel title="In plain words">
      <div className="grid-3">
        <div>
          <div className="section-title">What this means</div>
          {meaning ? <ClippedMarkdown source={meaning} /> : null}
          {inc.description ? (
            <>
              {meaning ? <div className="small muted">Found here:</div> : null}
              <ClippedMarkdown source={inc.description} />
            </>
          ) : null}
          {!meaning && !inc.description ? <p className="muted small">Nobody described this incident.</p> : null}
          {inc.potential_impact ? (
            <>
              <div className="small muted">If it is an attack:</div>
              <ClippedMarkdown source={inc.potential_impact} />
            </>
          ) : null}
        </div>
        <div>
          <div className="section-title">Is it probably harmless?</div>
          {causes.length ? (
            <>
              <p className="small" style={{ margin: '0 0 4px' }}>It can be harmless if one of these is the reason:</p>
              <ul className="inc-causes">
                {causes.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
              <p className="small" style={{ margin: '4px 0 0' }}>If you do not recognise any of them, treat it as a real problem.</p>
            </>
          ) : rule.isFetching ? (
            <Skeleton rows={2} />
          ) : (
            <p className="muted small">ILIOS knows no typical harmless reason for this. Treat it as a real problem until you have checked.</p>
          )}
        </div>
        <div>
          <div className="section-title">Do this first</div>
          {inc.recommended_response ? (
            <ClippedMarkdown source={inc.recommended_response} />
          ) : (
            <p className="muted small">There is no advice for this one. Look at the evidence, and ask the person who uses the computer whether they did this.</p>
          )}
        </div>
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
