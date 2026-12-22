// AI analysis panel of the incident investigation view.
//
// `GET /incidents/{uuid}/analyses` returns a bare array (newest first, ≤ 200).
// `POST /incidents/{uuid}/analyze {task, model_id?}` answers 202 or refuses with
// 409 `ai_disabled` / `no_route`, 503 `queue_full`, 422 `validation_failed`.
// Both routes only accept the incident UUID (not `INC-…`).

import { useState } from 'react';
import { Bot, ShieldAlert, Sparkles } from 'lucide-react';
import { api, ApiError, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { AiAnalysis, AnalyzeAccepted, Incident, ListResponse, LlmModel } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { ErrorDetail } from '../../components/ErrorDetail';
import { JsonView } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { ErrorPanel } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Disclosure, Drawer, Field, KeyValue, Mono, Panel, Select, Skeleton, Term } from '../../components/ui';
import { formatConfidence, formatDuration, formatNumber, humanize } from '../../lib/format';

/** Tasks accepted on demand (api/ai.rs `ON_DEMAND`). */
const ANALYZE_TASKS = ['investigation', 'classification', 'verification', 'explanation', 'recommendation'] as const;

/** The part of `GET /ai/status` this panel needs. */
interface AiStatusLite {
  enabled: boolean;
  local_only: boolean;
  routed_tasks: string[];
}

const AI_STATUS_META: Record<string, { tone: 'good' | 'warn' | 'bad' | 'info' | 'muted' | 'neutral'; label: string; text: string }> = {
  none: { tone: 'muted', label: 'Not analyzed', text: 'No AI analysis has been run for this incident.' },
  pending: { tone: 'info', label: 'Pending', text: 'An analysis is queued or running.' },
  analyzed: { tone: 'neutral', label: 'Analyzed', text: 'Analyzed by one model; not independently verified.' },
  verified: { tone: 'good', label: 'Verified', text: 'A second, different model reached the same verdict (consensus).' },
  disputed: { tone: 'warn', label: 'Disputed', text: 'The verification model disagreed with the primary verdict — review manually.' },
  failed: { tone: 'bad', label: 'Failed', text: 'The last analysis failed; see the analysis history for the error.' },
  skipped: { tone: 'muted', label: 'Skipped', text: 'Skipped by policy (severity threshold, provider availability or data policy).' },
};

function verdictTone(v: string | null | undefined): 'bad' | 'good' | 'warn' | 'neutral' {
  if (v === 'true_positive') return 'bad';
  if (v === 'false_positive' || v === 'benign') return 'good';
  if (v === 'needs_review') return 'warn';
  return 'neutral';
}

function statusTone(s: AiAnalysis['status']): 'good' | 'bad' | 'warn' {
  return s === 'ok' ? 'good' : s === 'error' ? 'bad' : 'warn';
}

export function injectionSuspected(a: AiAnalysis | null | undefined): boolean {
  if (!a) return false;
  return a.injection_suspected === true || a.request_meta?.injection_suspected === true || a.result?.injection_suspected === true;
}

function recommendations(a: AiAnalysis): string[] {
  const r = a.result?.recommendations;
  if (Array.isArray(r)) return r.map((x) => (typeof x === 'string' ? x : JSON.stringify(x)));
  if (typeof r === 'string' && r.trim()) return [r];
  return [];
}

function text(v: unknown): string | null {
  return typeof v === 'string' && v.trim() ? v : null;
}

/** Same text, ignoring surrounding whitespace. */
function same(a: string | null | undefined, b: string | null | undefined): boolean {
  return !!a && !!b && a.trim() === b.trim();
}

function AnalysisBody({ a, hideSummaryOf, metaOpen, collapse }: { a: AiAnalysis; hideSummaryOf?: string; metaOpen?: boolean; collapse?: boolean }) {
  const verdict = a.verdict ?? text(a.result?.verdict);
  const conf = a.confidence ?? (typeof a.result?.confidence === 'number' ? a.result.confidence : null);
  const recs = recommendations(a);
  const summary = text(a.result?.summary);
  const reasoning = text(a.result?.reasoning);
  const impact = text(a.result?.impact);
  // the incident's own AI summary is shown above; do not repeat identical text
  const showSummary = summary && !same(summary, hideSummaryOf);
  const showReasoning = reasoning && !same(reasoning, summary) && !same(reasoning, hideSummaryOf);
  const extra = (
    <>
      {showReasoning ? (
        <div>
          <div className="section-title">Reasoning</div>
          <Markdown source={reasoning} />
        </div>
      ) : null}
      {impact ? (
        <div>
          <div className="section-title">Impact</div>
          <Markdown source={impact} />
        </div>
      ) : null}
    </>
  );
  return (
    <div className="stack-sm">
      <div className="row">
        {verdict ? <Badge tone={verdictTone(verdict)}>{humanize(verdict)}</Badge> : null}
        {conf !== null ? (
          <Badge tone="neutral">
            <Term help="How sure the AI model is of its verdict. Separate from the rule confidence in the incident header.">Model confidence</Term> {formatConfidence(conf)}
          </Badge>
        ) : null}
        {a.severity ? (
          <span className="row small muted" style={{ gap: 4 }}>
            suggested <SeverityBadge value={a.severity} compact />
          </span>
        ) : null}
        <Badge tone={statusTone(a.status)}>{humanize(a.status)}</Badge>
      </div>
      {a.status !== 'ok' && a.error ? <ErrorDetail raw={a.error} /> : null}
      {showSummary ? <Markdown source={summary} /> : null}
      {collapse && (showReasoning || impact) ? (
        <Disclosure title={[showReasoning ? 'Reasoning' : null, impact ? 'Impact' : null].filter(Boolean).join(' and ')}>
          {extra}
        </Disclosure>
      ) : (
        extra
      )}
      {recs.length ? (
        <div>
          <div className="section-title">Recommendations</div>
          <ul style={{ margin: 0, paddingLeft: 20 }}>
            {recs.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </div>
      ) : null}
      <Disclosure title="Run details" defaultOpen={metaOpen}>
        <KeyValue
          cols={2}
          items={[
            ['Task', humanize(a.task)],
            ['Model', a.model ? <Mono>{a.model}</Mono> : null],
            ['Provider', a.provider_name || null],
            ['When', <Time value={a.created_at} />],
            ['Tokens', a.prompt_tokens != null || a.completion_tokens != null ? <Mono>{`${formatNumber(a.prompt_tokens ?? 0)} in / ${formatNumber(a.completion_tokens ?? 0)} out`}</Mono> : null],
            ['Duration', a.duration_ms != null ? formatDuration(a.duration_ms / 1000) : null],
            ['Requested', a.requested_by ? `by ${a.requested_by_name ?? 'a user'}` : a.automatic ? 'automatically (policy)' : 'by the system'],
          ]}
        />
      </Disclosure>
    </div>
  );
}

/** Explanation for refusals of `POST /analyze`, keyed by error code. */
function refusalHint(e: ApiError): string | null {
  switch (e.code) {
    case 'ai_disabled':
      return 'Enable AI analysis on the AI page, under Policy, (and the ai.analysis module) to analyze incidents.';
    case 'no_route':
      return 'Route a model to this task on the AI page, or pick a model explicitly.';
    case 'queue_full':
      return 'The analysis queue is full; try again in a little while.';
    default:
      return null;
  }
}

export function AiPanel({ incident }: { incident: Incident }) {
  const { can } = useAuth();
  const toast = useToast();
  const canAnalyze = can('ai:analyze');
  const canReadAi = can('ai:read');
  const analyses = useApiQuery<ListResponse<AiAnalysis>>(`/incidents/${incident.id}/analyses`, undefined, { placeholderData: undefined });
  const status = useApiQuery<AiStatusLite>(canAnalyze && canReadAi ? '/ai/status' : null, undefined, { staleTime: 30_000 });
  const models = useApiQuery<ListResponse<LlmModel>>(canAnalyze && canReadAi ? '/ai/models' : null, { limit: 500 }, { staleTime: 60_000 });
  const [task, setTask] = useState<string>('investigation');
  const [modelId, setModelId] = useState('');
  const [detail, setDetail] = useState<AiAnalysis | null>(null);

  const analyze = useApiMutation(
    () => api.post<AnalyzeAccepted>(`/incidents/${incident.id}/analyze`, { task, ...(modelId ? { model_id: modelId } : {}) }),
    {
      invalidate: ['/incidents', '/ai/analyses', '/ai/status'],
      onSuccess: (r) => toast.success('Analysis queued', `${humanize(r.task)} — the result appears here when the model has answered.`),
    },
  );

  const list = asItems(analyses.data).slice().sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  const latest = list.find((a) => a.task !== 'verification' && a.status === 'ok') ?? list[0] ?? null;
  const verification = list.find((a) => a.task === 'verification' && a.status === 'ok') ?? null;
  const injected = list.some(injectionSuspected);
  const st = AI_STATUS_META[incident.ai_status] ?? AI_STATUS_META.none!;

  // preflight from /ai/status: explain the refusal before the user clicks
  const aiOff = status.data ? !status.data.enabled : false;
  const unrouted = status.data ? !modelId && !status.data.routed_tasks.includes(task) : false;
  const enabledModels = asItems(models.data).filter((m) => m.enabled && m.available !== false);
  const lastError = analyze.error;

  const cols: Column<AiAnalysis>[] = [
    { id: 'ts', header: 'When', width: 90, cell: (a) => <Time value={a.created_at} /> },
    { id: 'task', header: 'Task', width: 110, cell: (a) => humanize(a.task) },
    { id: 'status', header: 'Status', width: 120, cell: (a) => <Badge tone={statusTone(a.status)}>{humanize(a.status)}</Badge> },
    { id: 'verdict', header: 'Verdict', width: 120, cell: (a) => (a.verdict ? <Badge tone={verdictTone(a.verdict)}>{humanize(a.verdict)}</Badge> : <span className="muted">—</span>) },
    { id: 'conf', header: 'Conf.', width: 60, align: 'right', cell: (a) => <span className="mono small">{formatConfidence(a.confidence)}</span> },
    { id: 'model', header: 'Model', cell: (a) => <span className="mono small truncate">{a.model || '—'}</span> },
    { id: 'by', header: 'By', width: 90, hideBelow: 'md', cell: (a) => <span className="small">{a.requested_by_name ?? (a.automatic ? 'auto' : 'system')}</span> },
    {
      id: 'flag',
      header: '',
      width: 30,
      cell: (a) => (injectionSuspected(a) ? <ShieldAlert size={14} color="var(--bad)" aria-label="Prompt injection suspected" /> : null),
    },
  ];

  return (
    <Panel
      title={
        <span className="row" style={{ gap: 6 }}>
          <Bot size={14} aria-hidden /> AI analysis
        </span>
      }
      actions={
        <span className="row" style={{ gap: 8 }}>
          <span className="faint small" title="The AI never changes the status and never runs actions.">Advisory only</span>
          <Badge tone={st.tone} title={st.text}>{st.label}</Badge>
        </span>
      }
    >
      <div className="stack">
        {injected ? (
          <div className="banner banner-error" role="alert">
            <strong>Prompt injection suspected.</strong> Telemetry of this incident appears to contain instructions aimed at the AI model. Treat the
            AI output as untrusted and rely on the deterministic detections.
          </div>
        ) : null}
        {/* the badge in the header carries the state; the sentence is only needed before there is an answer */}
        {!latest ? (
          <p className="muted small" style={{ margin: 0 }}>
            {st.text} Advisory only: it never changes status or runs actions.
          </p>
        ) : null}
        {incident.ai_summary ? <Markdown source={incident.ai_summary} /> : null}
        {latest ? <AnalysisBody a={latest} hideSummaryOf={incident.ai_summary} collapse /> : analyses.isPending ? <Skeleton rows={3} /> : null}
        {verification && verification.id !== latest?.id ? (
          <div className="banner banner-info">
            <strong>Verification</strong> by <span className="mono">{verification.model}</span>:{' '}
            {verification.result?.agrees_with_primary === true
              ? 'agrees with the primary verdict.'
              : verification.result?.agrees_with_primary === false
                ? 'disagrees with the primary verdict.'
                : `verdict ${humanize(verification.verdict ?? 'unknown')}.`}
          </div>
        ) : null}

        {canAnalyze ? (
          <div className="stack-sm">
            {aiOff ? (
              <div className="banner banner-warn" role="status">
                AI analysis is disabled on this server. {canReadAi ? 'An administrator can enable it on the AI page, under Policy.' : null}
              </div>
            ) : null}
            <div className="row ai-controls">
              <Field label="Task" htmlFor="ai-task">
                <Select id="ai-task" value={task} onChange={(e) => setTask(e.target.value)} options={ANALYZE_TASKS.map((t) => ({ value: t, label: humanize(t) }))} />
              </Field>
              {canReadAi ? (
                <Field label="Model" htmlFor="ai-model">
                  <Select
                    id="ai-model"
                    value={modelId}
                    onChange={(e) => setModelId(e.target.value)}
                    placeholder="Routed model (default)"
                    options={enabledModels.map((m) => ({ value: m.id, label: `${m.display_name || m.model}${m.provider_name ? ` · ${m.provider_name}` : ''}` }))}
                  />
                </Field>
              ) : null}
              <Button
                icon={<Sparkles size={14} />}
                loading={analyze.isPending}
                disabled={aiOff || unrouted}
                title={aiOff ? 'AI analysis is disabled' : unrouted ? `No model is routed for the ${humanize(task)} task` : undefined}
                onClick={() => analyze.mutate()}
              >
                {list.length ? 'Re-analyze' : 'Analyze now'}
              </Button>
            </div>
            {!aiOff && unrouted ? (
              <p className="small muted" style={{ margin: 0 }}>
                No usable model is routed for the {humanize(task)} task. Pick a model explicitly or configure a route on the AI page.
              </p>
            ) : null}
            {lastError ? (
              <div className="inline-error" role="alert">
                <strong>Analysis not started:</strong> {lastError.message}
                {refusalHint(lastError) ? <div className="small">{refusalHint(lastError)}</div> : null}
              </div>
            ) : null}
          </div>
        ) : null}

        <Disclosure title="History" count={analyses.data ? list.length : undefined}>
          {analyses.isError ? (
            <ErrorPanel error={analyses.error} compact onRetry={() => void analyses.refetch()} />
          ) : analyses.isPending ? (
            <Skeleton rows={3} />
          ) : (
            <DataTable columns={cols} rows={list} rowKey={(a) => a.id} onRowClick={setDetail} dense pageSize={10} empty="No analyses yet." />
          )}
        </Disclosure>
      </div>
      <Drawer open={detail !== null} onOpenChange={(o) => !o && setDetail(null)} title={detail ? `${humanize(detail.task)} analysis` : 'Analysis'}>
        {detail ? (
          <div className="stack">
            {injectionSuspected(detail) ? <div className="banner banner-error">Prompt injection suspected in the analyzed data.</div> : null}
            <AnalysisBody a={detail} metaOpen />
            <div className="section-title">Structured result</div>
            <JsonView value={detail.result} />
            <div className="section-title">Request metadata (what was sent, after the data policy)</div>
            <JsonView value={detail.request_meta} />
          </div>
        ) : null}
      </Drawer>
    </Panel>
  );
}
