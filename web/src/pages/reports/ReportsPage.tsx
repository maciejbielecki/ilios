import { useState } from 'react';
import { useNavigate } from 'react-router';
import { Download, FilePlus2, FileText, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage, totalOf } from '../../api/client';
import { downloadReport } from './download';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { REPORT_KINDS, type IncidentSummary, type ListResponse, type Report, type ReportKind } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { SystemSelect, TimeRangeSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { useMeasuredWidth } from '../../lib/useElementWidth';
import { SplitView } from '../../components/SplitView';
import { Summary } from '../../components/Summary';
import '../../styles/settings.css';
import { Badge, Button, Checkbox, ConfirmButton, Field, IconButton, InlineError, Input, Modal, PageHeader, Panel, Select, Toolbar } from '../../components/ui';
import { formatNumber, humanize, incidentRef } from '../../lib/format';
import { REPORT_KIND_ACTION, REPORT_KIND_HINT as KIND_HINT, REPORT_KIND_LABEL } from './kinds';
import { formatReportSize } from './size';
import { reportsSummary } from './outline';
import { t, tn } from '../../i18n';

const GUIDE = 'page-reports';

/** Nominal widths (px) of the list's columns, in the order they are dropped last to first. */
export const REPORT_COLUMN_WIDTHS = { title: 200, created: 110, act: 130, kind: 150, size: 90, ai: 170, by: 120, format: 90, period: 190, audience: 130 } as const;
const ALWAYS: (keyof typeof REPORT_COLUMN_WIDTHS)[] = ['title', 'created', 'act'];
const BY_PRIORITY: (keyof typeof REPORT_COLUMN_WIDTHS)[] = ['kind', 'size', 'ai', 'by', 'format', 'period', 'audience'];
const COLUMN_MARGIN = 24;

/** Columns that fit the list's own width (the sum of their nominal widths plus a margin never exceeds it); all when unmeasured. */
export function reportColumnIds(width: number | null): Set<string> {
  const ids = new Set<string>(ALWAYS);
  let sum = ALWAYS.reduce((n, k) => n + REPORT_COLUMN_WIDTHS[k], 0);
  for (const k of BY_PRIORITY) {
    if (width !== null && width > 0 && sum + REPORT_COLUMN_WIDTHS[k] + COLUMN_MARGIN > width) break;
    sum += REPORT_COLUMN_WIDTHS[k];
    ids.add(k);
  }
  return ids;
}

function ReportsGuide() {
  return (
    <PageGuide id={GUIDE} title={t('How reports work')}>
      <p>
        {t('A report is a readable summary written from the data ILIOS already stores: one incident, one system, or everything in a period. It is a snapshot: it does not change later. An AI-written narrative can be added as a separate, labelled section.')}
      </p>
      <FlowDiagram
        label={t('From a request to a report')}
        layout="pipeline"
        nodes={[
          { id: 'choose', label: t('You choose'), sublabel: t('a kind, a system or incident, a period') },
          { id: 'build', label: t('The server builds it'), sublabel: t('from stored incidents, events and audit data') },
          { id: 'ai', label: t('Optional: AI narrative'), sublabel: t('only if AI is on and routed for reports') },
          { id: 'read', label: t('You read or download it'), sublabel: t('it stays in this list') },
        ]}
      />
    </PageGuide>
  );
}


/** Subset of `GET /ai/status` used to explain whether a narrative can be produced. */
interface AiAvailability {
  enabled: boolean;
  routed_tasks?: string[];
}

/** Request body of `POST /reports` (`api/reports.rs` `CreateBody`, unknown fields rejected). */
export function reportBody(f: { kind: ReportKind; title: string; incident_id: string; system_id: string; range: string; use_ai: boolean; audience: string }) {
  const params: Record<string, string> = {};
  if (f.kind === 'incident') params.incident_id = f.incident_id;
  else {
    if (f.system_id) params.system_id = f.system_id;
    params.range = f.range;
  }
  return {
    kind: f.kind,
    ...(f.title.trim() ? { title: f.title.trim() } : {}),
    params,
    use_ai: f.use_ai,
    ...(f.use_ai && f.audience.trim() ? { audience: f.audience.trim() } : {}),
  };
}

function GenerateDialog({ open, onOpenChange, initialKind = 'security_overview' }: { open: boolean; onOpenChange: (o: boolean) => void; initialKind?: ReportKind }) {
  const toast = useToast();
  const navigate = useNavigate();
  const { can } = useAuth();
  const [f, setF] = useState({ kind: initialKind, title: '', incident_id: '', system_id: '', range: '7d', use_ai: false, audience: '' });
  const kinds = useReportKinds();
  const canIncidents = can('incidents:read');
  const incidents = useApiQuery<ListResponse<IncidentSummary>>(open && f.kind === 'incident' && canIncidents ? '/incidents' : null, {
    limit: 200,
    sort: 'created_at',
    order: 'desc',
  });
  const ai = useApiQuery<AiAvailability>(open && f.use_ai && can('ai:read') ? '/ai/status' : null);
  const needsIncident = f.kind === 'incident';
  const needsSystem = f.kind === 'system_summary';
  const gen = useApiMutation((body: ReturnType<typeof reportBody>) => api.post<Report>('/reports', body), {
    invalidate: ['/reports'],
    onSuccess: (r) => {
      toast.success(t('Report generated'));
      onOpenChange(false);
      if (r?.id) navigate(`/reports/${r.id}`);
    },
  });
  const fe = gen.error?.fieldErrors() ?? {};
  const valid = (!needsIncident || f.incident_id) && (!needsSystem || f.system_id);
  const aiNote = ai.data
    ? !ai.data.enabled
      ? t('AI is disabled in the AI policy: the report will say that no narrative was included.')
      : ai.data.routed_tasks && !ai.data.routed_tasks.includes('report')
        ? t("No AI route is configured for the 'report' task: the report will say that no narrative was included.")
        : null
    : null;
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={t('Generate report')}
      description={t('Reports are generated on the server from stored data (Markdown). An optional AI narrative is added as a separate, labelled section.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={gen.isPending} disabled={!valid} onClick={() => gen.mutate(reportBody(f))}>
            {t('Generate')}
          </Button>
        </>
      }
    >
      <div className="form-stack">
        <Field label={t('Kind')} htmlFor="rep-kind" required hint={KIND_HINT[f.kind]} error={fe.kind}>
          <Select
            id="rep-kind"
            value={f.kind}
            onChange={(e) => setF({ ...f, kind: e.target.value as ReportKind })}
            options={kinds.map((k) => ({ value: k, label: REPORT_KIND_LABEL[k] }))}
          />
        </Field>
        <Field label={t('Title')} htmlFor="rep-title" hint={t('Optional; the server picks a title otherwise.')} error={fe.title}>
          <Input id="rep-title" value={f.title} maxLength={200} onChange={(e) => setF({ ...f, title: e.target.value })} />
        </Field>
        {needsIncident ? (
          <Field label={t('Incident')} htmlFor="rep-inc" required error={fe['params.incident_id']} hint={canIncidents ? undefined : t('Your role cannot list incidents (incidents:read).')}>
            <Select
              id="rep-inc"
              value={f.incident_id}
              onChange={(e) => setF({ ...f, incident_id: e.target.value })}
              placeholder={incidents.isPending && canIncidents ? t('Loading…') : t('Select an incident')}
              disabled={!canIncidents}
              options={asItems(incidents.data).map((i) => ({ value: i.id, label: `${incidentRef(i)} · ${i.title}` }))}
            />
          </Field>
        ) : (
          <>
            <Field label={t('System')} htmlFor="rep-sys" required={needsSystem} error={fe['params.system_id']} hint={needsSystem ? undefined : t('Empty = all systems.')}>
              <SystemSelect id="rep-sys" value={f.system_id} onChange={(v) => setF({ ...f, system_id: v })} required={needsSystem} />
            </Field>
            <Field label={t('Period')} error={fe['params.range']}>
              <TimeRangeSelect value={f.range} onChange={(v) => setF({ ...f, range: v })} />
            </Field>
          </>
        )}
        <Checkbox checked={f.use_ai} onChange={(v) => setF({ ...f, use_ai: v })} label={t("Add an AI-written narrative (uses the 'report' AI route and the AI data policy)")} />
        {f.use_ai ? (
          <Field label={t('Audience')} htmlFor="rep-aud" hint={t('Optional, e.g. management or IT operations.')} error={fe.audience}>
            <Input id="rep-aud" value={f.audience} maxLength={80} onChange={(e) => setF({ ...f, audience: e.target.value })} />
          </Field>
        ) : null}
        {aiNote ? (
          <div className="banner banner-warn" role="status">
            {aiNote}
          </div>
        ) : null}
        {gen.error && Object.keys(fe).length === 0 ? <InlineError error={gen.error} /> : null}
      </div>
    </Modal>
  );
}

/** The compliance report holds accounts and audit figures: the server gives it only to those who may read the audit log. */
function useReportKinds(): ReportKind[] {
  const { can } = useAuth();
  return REPORT_KINDS.filter((k) => k !== 'compliance_audit' || can('audit:read'));
}

/** Beside the list on very wide screens: the report kinds, each one click from the generate dialog. */
function GeneratePane({ canWrite, onPick }: { canWrite: boolean; onPick: (k: ReportKind) => void }) {
  const kinds = useReportKinds();
  return (
    <div className="stack">
      <h2 className="pane-title">{t('Generate a report')}</h2>
      <p className="muted small prose">{t('Pick a kind to start. You choose the system or incident and the period in the next step.')}</p>
      <ul className="report-kinds">
        {kinds.map((k) => (
          <li key={k}>
            <strong>{REPORT_KIND_LABEL[k]}</strong>
            <span className="muted small">{KIND_HINT[k]}</span>
            {canWrite ? (
              <Button size="sm" onClick={() => onPick(k)}>
                {REPORT_KIND_ACTION[k]}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      {canWrite ? null : <p className="muted small">{t('Your role can read reports but not generate them.')}</p>}
    </div>
  );
}

export default function ReportsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [kind, setKind] = useState('');
  const q = useApiQuery<ListResponse<Report>>('/reports', { kind, limit: 500 });
  const [generating, setGenerating] = useState<ReportKind | null>(null);
  const PANE_FROM = 2200;
  const [setBox, boxWidth] = useMeasuredWidth<HTMLDivElement>();
  const shown = reportColumnIds(boxWidth);
  const del = useApiMutation((id: string) => api.del(`/reports/${id}`), {
    invalidate: ['/reports'],
    onSuccess: () => toast.success(t('Report deleted')),
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const canWrite = can('reports:write');
  const kinds = useReportKinds();
  const columns: Column<Report>[] = [
    { id: 'title', header: t('Title'), grow: true, sortValue: (r) => r.title, cell: (r) => <span className="truncate">{r.title}</span> },
    { id: 'kind', header: t('Kind'), width: 150, sortValue: (r) => r.kind, cell: (r) => REPORT_KIND_LABEL[r.kind] ?? humanize(r.kind) },
    {
      id: 'ai',
      header: t('AI narrative'),
      width: 170,
      cell: (r) =>
        r.ai_generated ? (
          <Badge tone="info" title={t('AI-generated narrative by {model}', { model: r.ai_model })}>
            {r.ai_model || 'AI'}
          </Badge>
        ) : r.params?.use_ai ? (
          <span className="muted small" title={t('AI was requested but no narrative was produced; the report states why.')}>
            {t('requested, not included')}
          </span>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'by', header: t('Created by'), width: 120, sortValue: (r) => r.created_by_name ?? '', cell: (r) => r.created_by_name ?? <span className="muted">—</span> },
    { id: 'format', header: t('Format'), width: 90, cell: (r) => <span className="mono small">{r.format}</span> },
    {
      id: 'period',
      header: t('Covers'),
      width: 190,
      cell: (r) => (r.params?.from && r.params?.to ? <span className="small"><Time value={r.params.from} /> – <Time value={r.params.to} /></span> : r.params?.incident_id ? <span className="small muted">{t('one incident')}</span> : <span className="muted">—</span>),
    },
    { id: 'audience', header: t('Audience'), width: 130, cell: (r) => r.params?.audience ?? <span className="muted">—</span> },
    { id: 'size', header: t('Size'), width: 90, align: 'right', sortValue: (r) => r.size ?? 0, cell: (r) => <span className="mono small">{r.size != null ? formatReportSize(r.size) : '—'}</span> },
    { id: 'created', header: t('Created'), width: 110, sortValue: (r) => r.created_at, cell: (r) => <Time value={r.created_at} /> },
    {
      id: 'act',
      header: '',
      width: 130,
      cell: (r) => (
        <span className="row" style={{ flexWrap: 'nowrap' }} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <IconButton label={t('Download {title}', { title: r.title })} onClick={() => void downloadReport(r, (m) => toast.error(t('Download failed'), m))}>
            <Download size={14} />
          </IconButton>
          {canWrite ? (
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title={t('Delete report')} message={t('Delete report "{title}"?', { title: r.title })} confirmLabel={t('Delete')} onConfirm={() => del.mutateAsync(r.id)}>
              {t('Delete')}
            </ConfirmButton>
          ) : null}
        </span>
      ),
    },
  ];
  const visible = columns.filter((c) => c.id === 'act' || shown.has(c.id));
  return (
    <>
      <PageHeader
        title={t('Reports')}
        icon={<FileText size={20} />}
        subtitle={t('Incident, system, security and compliance reports generated from stored data.')}
        actions={
          <>
            <PageGuideTrigger id={GUIDE} />
            {canWrite ? (
              <Button variant="primary" icon={<FilePlus2 size={14} />} onClick={() => setGenerating('security_overview')}>
                {t('Generate report')}
              </Button>
            ) : null}
          </>
        }
      />
      {q.data ? <Summary tone="neutral">{reportsSummary(asItems(q.data), totalOf(q.data))}</Summary> : null}
      <ReportsGuide />
      <SplitView
        open={false}
        onClose={() => undefined}
        title={t('Generate a report')}
        detail={null}
        keepPaneFrom={PANE_FROM}
        placeholder={<GeneratePane canWrite={canWrite} onPick={setGenerating} />}
      >
      <div ref={setBox}>
      <Panel flush className="reports-panel">
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <Select
              aria-label={t('Kind')}
              value={kind}
              onChange={(e) => setKind(e.target.value)}
              placeholder={t('All kinds')}
              options={kinds.map((k) => ({ value: k, label: REPORT_KIND_LABEL[k] }))}
            />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => (
            <>
              <DataTable
                columns={visible}
                rows={asItems(d)}
                rowKey={(r) => r.id}
                onRowClick={(r) => navigate(`/reports/${r.id}`)}
                defaultSort={{ key: 'created', dir: 'desc' }}
                empty={t('No reports yet.')}
              />
              {totalOf(d) > asItems(d).length ? (
                <div className="small muted" style={{ padding: '8px 14px' }}>
                  {tn(totalOf(d), 'Newest {shown} of {n} report shown.', 'Newest {shown} of {n} reports shown.', { shown: formatNumber(asItems(d).length) })}
                </div>
              ) : null}
            </>
          )}
        </QueryState>
      </Panel>
      </div>
      </SplitView>
      {generating ? <GenerateDialog open initialKind={generating} onOpenChange={(o) => setGenerating(o ? generating : null)} /> : null}
    </>
  );
}
