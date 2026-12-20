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
import { Badge, Button, Checkbox, ConfirmButton, Field, IconButton, InlineError, Input, Modal, PageHeader, Panel, Select, Toolbar } from '../../components/ui';
import { humanize, incidentRef } from '../../lib/format';
import { REPORT_KIND_HINT as KIND_HINT, REPORT_KIND_LABEL } from './kinds';
import { formatReportSize } from './size';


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

function GenerateDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const navigate = useNavigate();
  const { can } = useAuth();
  const [f, setF] = useState({ kind: 'security_overview' as ReportKind, title: '', incident_id: '', system_id: '', range: '7d', use_ai: false, audience: '' });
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
      toast.success('Report generated');
      onOpenChange(false);
      if (r?.id) navigate(`/reports/${r.id}`);
    },
  });
  const fe = gen.error?.fieldErrors() ?? {};
  const valid = (!needsIncident || f.incident_id) && (!needsSystem || f.system_id);
  const aiNote = ai.data
    ? !ai.data.enabled
      ? 'AI is disabled in the AI policy: the report will say that no narrative was included.'
      : ai.data.routed_tasks && !ai.data.routed_tasks.includes('report')
        ? "No AI route is configured for the 'report' task: the report will say that no narrative was included."
        : null
    : null;
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Generate report"
      description="Reports are generated on the server from stored data (Markdown). An optional AI narrative is added as a separate, labelled section."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={gen.isPending} disabled={!valid} onClick={() => gen.mutate(reportBody(f))}>
            Generate
          </Button>
        </>
      }
    >
      <div className="form-stack">
        <Field label="Kind" htmlFor="rep-kind" required hint={KIND_HINT[f.kind]} error={fe.kind}>
          <Select
            id="rep-kind"
            value={f.kind}
            onChange={(e) => setF({ ...f, kind: e.target.value as ReportKind })}
            options={REPORT_KINDS.map((k) => ({ value: k, label: REPORT_KIND_LABEL[k] }))}
          />
        </Field>
        <Field label="Title" htmlFor="rep-title" hint="Optional; the server picks a title otherwise." error={fe.title}>
          <Input id="rep-title" value={f.title} maxLength={200} onChange={(e) => setF({ ...f, title: e.target.value })} />
        </Field>
        {needsIncident ? (
          <Field label="Incident" htmlFor="rep-inc" required error={fe['params.incident_id']} hint={canIncidents ? undefined : 'Your role cannot list incidents (incidents:read).'}>
            <Select
              id="rep-inc"
              value={f.incident_id}
              onChange={(e) => setF({ ...f, incident_id: e.target.value })}
              placeholder={incidents.isPending && canIncidents ? 'Loading…' : 'Select an incident'}
              disabled={!canIncidents}
              options={asItems(incidents.data).map((i) => ({ value: i.id, label: `${incidentRef(i)} · ${i.title}` }))}
            />
          </Field>
        ) : (
          <>
            <Field label="System" htmlFor="rep-sys" required={needsSystem} error={fe['params.system_id']} hint={needsSystem ? undefined : 'Empty = all systems.'}>
              <SystemSelect id="rep-sys" value={f.system_id} onChange={(v) => setF({ ...f, system_id: v })} required={needsSystem} />
            </Field>
            <Field label="Period" error={fe['params.range']}>
              <TimeRangeSelect value={f.range} onChange={(v) => setF({ ...f, range: v })} />
            </Field>
          </>
        )}
        <Checkbox checked={f.use_ai} onChange={(v) => setF({ ...f, use_ai: v })} label="Add an AI-written narrative (uses the 'report' AI route and the AI data policy)" />
        {f.use_ai ? (
          <Field label="Audience" htmlFor="rep-aud" hint="Optional, e.g. management or IT operations." error={fe.audience}>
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

export default function ReportsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [kind, setKind] = useState('');
  const q = useApiQuery<ListResponse<Report>>('/reports', { kind, limit: 500 });
  const [generating, setGenerating] = useState(false);
  const del = useApiMutation((id: string) => api.del(`/reports/${id}`), {
    invalidate: ['/reports'],
    onSuccess: () => toast.success('Report deleted'),
    onError: (e) => toast.error('Delete failed', errorMessage(e)),
  });
  const canWrite = can('reports:write');
  const columns: Column<Report>[] = [
    { id: 'title', header: 'Title', className: 'cell-grow', sortValue: (r) => r.title, cell: (r) => <span className="truncate">{r.title}</span> },
    { id: 'kind', header: 'Kind', width: 150, sortValue: (r) => r.kind, cell: (r) => REPORT_KIND_LABEL[r.kind] ?? humanize(r.kind) },
    {
      id: 'ai',
      header: 'AI narrative',
      width: 170,
      hideBelow: 'lg',
      cell: (r) =>
        r.ai_generated ? (
          <Badge tone="info" title={`AI-generated narrative by ${r.ai_model}`}>
            {r.ai_model || 'AI'}
          </Badge>
        ) : r.params?.use_ai ? (
          <span className="muted small" title="AI was requested but no narrative was produced; the report states why.">
            requested, not included
          </span>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'by', header: 'Created by', width: 120, hideBelow: 'lg', sortValue: (r) => r.created_by_name ?? '', cell: (r) => r.created_by_name ?? <span className="muted">—</span> },
    { id: 'size', header: 'Size', width: 90, align: 'right', hideBelow: 'sm', sortValue: (r) => r.size ?? 0, cell: (r) => <span className="mono small">{r.size != null ? formatReportSize(r.size) : '—'}</span> },
    { id: 'created', header: 'Created', width: 110, sortValue: (r) => r.created_at, cell: (r) => <Time value={r.created_at} /> },
    {
      id: 'act',
      header: '',
      width: 130,
      cell: (r) => (
        <span className="row" style={{ flexWrap: 'nowrap' }} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <IconButton label={`Download ${r.title}`} onClick={() => void downloadReport(r, (m) => toast.error('Download failed', m))}>
            <Download size={14} />
          </IconButton>
          {canWrite ? (
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title="Delete report" message={`Delete report "${r.title}"?`} confirmLabel="Delete" onConfirm={() => del.mutateAsync(r.id)}>
              Delete
            </ConfirmButton>
          ) : null}
        </span>
      ),
    },
  ];
  return (
    <>
      <PageHeader
        title="Reports"
        icon={<FileText size={20} />}
        subtitle="Incident, system, security and compliance reports generated from stored data."
        actions={
          canWrite ? (
            <Button variant="primary" icon={<FilePlus2 size={14} />} onClick={() => setGenerating(true)}>
              Generate report
            </Button>
          ) : null
        }
      />
      <Panel flush>
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <Select
              aria-label="Kind"
              value={kind}
              onChange={(e) => setKind(e.target.value)}
              placeholder="All kinds"
              options={REPORT_KINDS.map((k) => ({ value: k, label: REPORT_KIND_LABEL[k] }))}
            />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => (
            <>
              <DataTable
                columns={columns}
                rows={asItems(d)}
                rowKey={(r) => r.id}
                onRowClick={(r) => navigate(`/reports/${r.id}`)}
                defaultSort={{ key: 'created', dir: 'desc' }}
                empty="No reports yet."
              />
              {totalOf(d) > asItems(d).length ? (
                <div className="small muted" style={{ padding: '8px 14px' }}>
                  Newest {asItems(d).length} of {totalOf(d)} reports shown.
                </div>
              ) : null}
            </>
          )}
        </QueryState>
      </Panel>
      {generating ? <GenerateDialog open onOpenChange={setGenerating} /> : null}
    </>
  );
}
