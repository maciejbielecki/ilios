import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ArrowRightLeft, Bell, Bot, ChevronRight, Circle, CirclePlus, Gauge, Gavel, GitMerge, MessageSquare, Pencil, Radar, UserRound, Wrench, type LucideIcon } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Detection, Incident, ListResponse, RemediationAction, TimelineEntry } from '../../api/types';
import { Can } from '../../auth/Can';
import { Time } from '../../components/badges';
import { ErrorDetail } from '../../components/ErrorDetail';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, Panel, Textarea } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import '../../styles/incident.css';
import { actorLabel, actorTitle, aiHeadline, entryText, entryTitle, groupTimeline, isRoutine, kindLabel, recordCount, sortTimeline, splitAiError, type TimelineContext, type TimelineGroup } from './IncidentTimelineGroups';
import { t, tn } from '../../i18n';

export { entryText, sortTimeline };

/** Full history, oldest first (server default limit 1000, max 5000). Shared by every consumer through the query key. */
export function useIncidentTimeline(incidentId: string) {
  return useApiQuery<ListResponse<TimelineEntry>>(`/incidents/${incidentId}/timeline`, { limit: 5000 }, { placeholderData: undefined });
}

/**
 * Remediations of the incident by id, for the wording of the remediation entries (withdrawn, catalog label).
 * Same query as the Remediation panel, so it is shared; the entries read fine without it while it loads.
 */
export function useTimelineContext(incidentId: string, incident?: Pick<Incident, 'rule_id' | 'rule'>): TimelineContext {
  const q = useApiQuery<ListResponse<RemediationAction>>(`/incidents/${incidentId}/remediations`, { limit: 200 }, { placeholderData: undefined });
  // rule names come from data other parts of the page loaded (the incident, the Evidence tab's detections);
  // this observer never fetches on its own
  const dets = useApiQuery<ListResponse<Detection>>(`/incidents/${incidentId}/detections`, { limit: 500 }, { enabled: false, placeholderData: undefined });
  return useMemo(() => {
    const ruleNames = new Map<string, string>();
    for (const d of asItems(dets.data)) if (d.rule_id && d.rule_name) ruleNames.set(d.rule_id, d.rule_name);
    if (incident?.rule_id && incident.rule?.name) ruleNames.set(incident.rule_id, incident.rule.name);
    return { remediations: new Map(asItems(q.data).map((r) => [r.id, r])), ruleNames };
  }, [q.data, incident?.rule_id, incident?.rule?.name, dets.data]);
}

/** `merged` entries carry `into_id/into_ref` (source side) or `from_id/from_ref` (target side). */
function MergeLink({ e }: { e: TimelineEntry }) {
  if (e.kind !== 'merged') return null;
  const d = e.data ?? {};
  const id = typeof d.into_id === 'string' ? d.into_id : typeof d.from_id === 'string' ? d.from_id : null;
  const ref = typeof d.into_ref === 'string' ? d.into_ref : typeof d.from_ref === 'string' ? d.from_ref : null;
  if (!id) return null;
  return (
    <Link to={`/incidents/${id}`} className="mono small">
      {ref ?? t('Open incident')}
    </Link>
  );
}

/** Text of an entry; the raw error of a failed AI run goes through `ErrorDetail`. */
function EntryBody({ e, text, ctx }: { e: TimelineEntry; text: string; ctx?: TimelineContext }) {
  const ai = splitAiError(e);
  if (ai) {
    return (
      <div className="tl-summary">
        <div>{aiHeadline(ai.head)}</div>
        <ErrorDetail raw={ai.error} compact />
      </div>
    );
  }
  return (
    <div className="tl-summary" style={{ whiteSpace: 'pre-wrap' }} title={entryTitle(e, ctx)}>
      {text || <span className="muted">—</span>}
    </div>
  );
}

const KIND_ICON: Record<string, LucideIcon> = {
  created: CirclePlus,
  comment: MessageSquare,
  decision: Gavel,
  status_change: ArrowRightLeft,
  severity_change: Gauge,
  field_change: Pencil,
  assignment: UserRound,
  detection: Radar,
  ai_analysis: Bot,
  ai_verification: Bot,
  notification: Bell,
  merged: GitMerge,
};

/** One glyph per kind of entry, so the history can be scanned before it is read. */
function KindIcon({ kind }: { kind: string }) {
  const Icon = KIND_ICON[kind] ?? (kind.startsWith('remediation') ? Wrench : Circle);
  return <Icon size={13} className="tl-icon" aria-hidden />;
}

function toneClass(e: TimelineEntry): string {
  return `tl-${e.actor_type === 'api_token' ? 'user' : e.actor_type}`;
}

function Entry({ e, ctx }: { e: TimelineEntry; ctx: TimelineContext }) {
  return (
    <li className={toneClass(e)}>
      <div className="tl-head">
        <KindIcon kind={e.kind} />
        <span className="tl-kind">{kindLabel(e, ctx)}</span>
        <span className="small" title={actorTitle(e)}>{actorLabel(e)}</span>
        <span className="faint small">
          <Time value={e.ts} absolute />
        </span>
      </div>
      <EntryBody e={e} text={entryText(e, ctx)} ctx={ctx} />
      <MergeLink e={e} />
    </li>
  );
}

function GroupRow({ g, ctx }: { g: TimelineGroup; ctx: TimelineContext }) {
  const [open, setOpen] = useState(false);
  if (g.entries.length === 1) return <Entry e={g.entries[0]!} ctx={ctx} />;
  const head = g.entries[0]!;
  // the list may run in either direction: show the span oldest → newest
  const span = Date.parse(g.first) <= Date.parse(g.last) ? [g.first, g.last] : [g.last, g.first];
  return (
    <li className={toneClass(head)}>
      <div className="tl-head">
        <KindIcon kind={head.kind} />
        <span className="tl-kind">{g.label}</span>
        <span className="small tl-count">×{g.entries.length}</span>
        <span className="faint small">
          <Time value={span[0]} absolute /> – <Time value={span[1]} absolute />
        </span>
      </div>
      <EntryBody e={head} text={g.text} ctx={ctx} />
      <button type="button" className="tl-expand" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <ChevronRight size={12} className="tl-chevron" aria-hidden /> {open ? tn(g.entries.length, 'Hide {n} entry', 'Hide {n} entries') : tn(g.entries.length, 'Show {n} entry', 'Show {n} entries')}
      </button>
      {open ? (
        <ul className="tl-sub">
          {g.entries.map((e) => (
            <li key={e.id} className="small">
              <Time value={e.ts} absolute /> <span className="muted" title={actorTitle(e)}>{actorLabel(e)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

/** Open the routine entries by default only for a short history. */
const ROUTINE_OPEN_BELOW = 10;

/**
 * Grouped list of entries, in the given order; `pageSize` shows that many groups and a "Show more" button.
 * `foldRoutine` puts system noise (repeated detections, automatic status changes) behind "Show N routine entries".
 */
export function TimelineList({ entries, pageSize, ctx, foldRoutine }: { entries: TimelineEntry[]; pageSize?: number; ctx: TimelineContext; foldRoutine?: boolean }) {
  const [shown, setShown] = useState(pageSize ?? Infinity);
  const [routineOpen, setRoutineOpen] = useState(entries.length < ROUTINE_OPEN_BELOW);
  const groups = groupTimeline(entries, ctx);
  const routine = foldRoutine ? groups.filter(isRoutine) : [];
  const folded = routine.length > 0 && !routineOpen;
  const listed = folded ? groups.filter((g) => !isRoutine(g)) : groups;
  const visible = listed.slice(0, shown);
  const records = recordCount(routine);
  return (
    <>
      <ol className="timeline">
        {visible.map((g) => (
          <GroupRow key={g.key} g={g} ctx={ctx} />
        ))}
      </ol>
      {pageSize && listed.length > visible.length ? (
        <button type="button" className="link-button small" onClick={() => setShown((n) => n + pageSize)}>
          {t('Show {n} more ({older} older)', { n: Math.min(pageSize, listed.length - visible.length), older: listed.length - visible.length })}
        </button>
      ) : null}
      {routine.length > 0 ? (
        <button type="button" className="tl-expand tl-routine" aria-expanded={routineOpen} onClick={() => setRoutineOpen((o) => !o)}>
          <ChevronRight size={12} className="tl-chevron" aria-hidden />{' '}{routineOpen ? tn(records, 'Hide {n} routine entry', 'Hide {n} routine entries') : tn(records, 'Show {n} routine entry', 'Show {n} routine entries')}
        </button>
      ) : null}
    </>
  );
}

const TIMELINE_PAGE = 15;

/** The full, grouped history, newest first. */
export function IncidentTimeline({ incidentId, incident }: { incidentId: string; incident?: Pick<Incident, 'rule_id' | 'rule'> }) {
  const q = useIncidentTimeline(incidentId);
  const ctx = useTimelineContext(incidentId, incident);
  return (
    <Panel title={t('Timeline')}>
      <QueryState query={q} skeletonRows={6} compact>
        {(d) => {
          const entries = sortTimeline(asItems(d)).reverse();
          if (entries.length === 0) return <p className="muted">{t('No history yet.')}</p>;
          const n = groupTimeline(entries, ctx).length;
          return (
            <div className="stack-sm">
              <p className="muted small" style={{ margin: 0 }}>
                {n !== entries.length
                  ? tn(entries.length, 'Newest first. {n} record, grouped into {entries} entries.', 'Newest first. {n} records, grouped into {entries} entries.', { entries: formatNumber(n) })
                  : tn(entries.length, 'Newest first. {n} record.', 'Newest first. {n} records.')}
              </p>
              <TimelineList entries={entries} pageSize={TIMELINE_PAGE} ctx={ctx} foldRoutine />
            </div>
          );
        }}
      </QueryState>
    </Panel>
  );
}

export function CommentBox({ incidentId }: { incidentId: string }) {
  const toast = useToast();
  const [text, setText] = useState('');
  const comment = useApiMutation(() => api.post(`/incidents/${incidentId}/comments`, { text }), {
    invalidate: ['/incidents'],
    onSuccess: () => {
      setText('');
      toast.success(t('Comment added'));
    },
    onError: (e) => toast.error(t('Comment not saved'), e.message),
  });
  return (
    <Can perm="incidents:write">
      <form
        className="stack-sm"
        onSubmit={(e) => {
          e.preventDefault();
          if (text.trim()) comment.mutate();
        }}
      >
        <label htmlFor="inc-comment" className="field-label">
          {t('Add comment')}
        </label>
        <div className="comment-row">
          <Textarea id="inc-comment" rows={2} value={text} onChange={(e) => setText(e.target.value)} placeholder={t('Findings, next steps, hand-over notes…')} />
          <Button type="submit" icon={<MessageSquare size={14} />} loading={comment.isPending} disabled={!text.trim()}>
            {t('Comment')}
          </Button>
        </div>
      </form>
    </Can>
  );
}

const RECENT = 3;

/** Summary-tab block: comment box, past decisions and the latest few grouped entries. */
export function RecentActivity({ incidentId, incident, onShowAll }: { incidentId: string; incident?: Pick<Incident, 'rule_id' | 'rule'>; onShowAll: () => void }) {
  const q = useIncidentTimeline(incidentId);
  const ctx = useTimelineContext(incidentId, incident);
  return (
    <Panel
      title={t('Activity')}
      actions={
        <button type="button" className="link-button small" onClick={onShowAll}>
          {q.data ? t('Full timeline ({count})', { count: formatNumber(groupTimeline(asItems(q.data), ctx).length) }) : t('Full timeline')}
        </button>
      }
    >
      <div className="stack">
        <CommentBox incidentId={incidentId} />
        <QueryState query={q} skeletonRows={3} compact>
          {(d) => {
            const entries = sortTimeline(asItems(d));
            const decisions = entries.filter((e) => e.kind === 'decision');
            const groups = groupTimeline(entries, ctx);
            // decisions are listed above; the latest block shows everything else
            const others = groups.filter((g) => g.kind !== 'decision');
            // routine entries only when there is nothing else to show
            const meaningful = others.filter((g) => !isRoutine(g));
            const latest = (meaningful.length ? meaningful : others).slice(-RECENT).reverse();
            return (
              <>
                {decisions.length ? (
                  <div>
                    <div className="section-title">
                      <Gavel size={12} aria-hidden />{' '}{t('Decisions')}
                    </div>
                    <ul className="tl-decisions">
                      {decisions.map((e) => (
                        <li key={e.id} className="small">
                          <strong>{entryText(e, ctx).split('\n')[0] || humanize(String(e.data?.decision ?? 'decision'))}</strong>{' '}
                          <span className="faint">
                            — {e.actor_name} · <Time value={e.ts} absolute />
                          </span>
                          {typeof e.data?.note === 'string' && e.data.note ? <div className="muted">{e.data.note}</div> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {latest.length ? (
                  <div>
                    <div className="section-title">{t('Latest')}</div>
                    <TimelineList entries={latest.flatMap((g) => g.entries)} ctx={ctx} />
                  </div>
                ) : (
                  <p className="muted small">{t('No history yet.')}</p>
                )}
              </>
            );
          }}
        </QueryState>
      </div>
    </Panel>
  );
}
