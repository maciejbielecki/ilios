import { useState } from 'react';
import { Link } from 'react-router';
import { MessageSquare } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ListResponse, TimelineEntry } from '../../api/types';
import { Can } from '../../auth/Can';
import { Time } from '../../components/badges';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, Panel, Textarea } from '../../components/ui';
import { humanize } from '../../lib/format';

/** Text of a timeline entry: summary, or the comment / note carried in `data`. */
export function entryText(e: TimelineEntry): string {
  const d = e.data ?? {};
  const extra = typeof d.text === 'string' ? d.text : typeof d.note === 'string' ? d.note : '';
  if (e.summary && extra && !e.summary.includes(extra)) return `${e.summary}\n${extra}`;
  return e.summary || extra;
}

export function sortTimeline(entries: TimelineEntry[]): TimelineEntry[] {
  return entries.slice().sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts) || a.id - b.id);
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
      {ref ?? 'Open incident'}
    </Link>
  );
}

export function IncidentTimeline({ incidentId }: { incidentId: string }) {
  const toast = useToast();
  // full history, oldest first (server default limit 1000, max 5000)
  const q = useApiQuery<ListResponse<TimelineEntry>>(`/incidents/${incidentId}/timeline`, { limit: 5000 }, { placeholderData: undefined });
  const [text, setText] = useState('');
  const comment = useApiMutation(() => api.post(`/incidents/${incidentId}/comments`, { text }), {
    invalidate: ['/incidents'],
    onSuccess: () => {
      setText('');
      toast.success('Comment added');
    },
    onError: (e) => toast.error('Comment not saved', e.message),
  });

  return (
    <Panel title="Timeline">
      <div className="stack">
        <QueryState query={q} skeletonRows={6} compact>
          {(d) => {
            const entries = sortTimeline(asItems(d));
            if (entries.length === 0) return <p className="muted">No history yet.</p>;
            return (
              <ol className="timeline">
                {entries.map((e) => (
                  <li key={e.id} className={`tl-${e.actor_type === 'api_token' ? 'user' : e.actor_type}`}>
                    <div className="tl-head">
                      <span className="tl-kind">{humanize(e.kind)}</span>
                      <span className="small">{e.actor_name || humanize(e.actor_type)}</span>
                      <span className="faint small">
                        <Time value={e.ts} />
                      </span>
                    </div>
                    <div className="tl-summary" style={{ whiteSpace: 'pre-wrap' }}>
                      {entryText(e) || <span className="muted">—</span>}
                    </div>
                    <MergeLink e={e} />
                  </li>
                ))}
              </ol>
            );
          }}
        </QueryState>
        <Can perm="incidents:write">
          <form
            className="stack-sm"
            onSubmit={(e) => {
              e.preventDefault();
              if (text.trim()) comment.mutate();
            }}
          >
            <label htmlFor="inc-comment" className="field-label">
              Add comment
            </label>
            <Textarea id="inc-comment" rows={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="Findings, next steps, hand-over notes…" />
            <div className="form-actions">
              <Button type="submit" icon={<MessageSquare size={14} />} loading={comment.isPending} disabled={!text.trim()}>
                Comment
              </Button>
            </div>
          </form>
        </Can>
      </div>
    </Panel>
  );
}
