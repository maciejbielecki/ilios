import { useMemo } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ArrowLeft, Download, FileText, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Report } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { CodeBlock, JsonView } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { QueryState } from '../../components/QueryState';
import { IncidentRef, SystemRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, KeyValue, PageHeader, Panel } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { formatReportSize } from './size';
import { downloadReport } from './download';
import { REPORT_KIND_LABEL } from './kinds';

function Content({ report }: { report: Report }) {
  const content = report.content ?? '';
  const parsed = useMemo(() => {
    if (report.format !== 'json') return undefined;
    try {
      return { ok: true as const, value: JSON.parse(content) as unknown };
    } catch {
      return { ok: false as const };
    }
  }, [report.format, content]);

  if (!content) return <p className="muted">This report has no content.</p>;
  if (report.format === 'html') {
    // sandbox="" : no scripts, no same-origin access, no forms, no navigation
    return <iframe title={report.title} sandbox="" srcDoc={content} style={{ width: '100%', minHeight: '70vh', border: '1px solid var(--border)', borderRadius: 6, background: '#fff' }} />;
  }
  if (report.format === 'json') {
    return parsed?.ok ? <JsonView value={parsed.value} maxHeight="75vh" /> : <CodeBlock maxHeight="75vh">{content}</CodeBlock>;
  }
  return <Markdown source={content} />;
}

export default function ReportViewPage() {
  const { id } = useParams();
  const toast = useToast();
  const navigate = useNavigate();
  const { can } = useAuth();
  const q = useApiQuery<Report>(id ? `/reports/${id}` : null, undefined, { placeholderData: undefined });
  const del = useApiMutation(() => api.del(`/reports/${id as string}`), {
    invalidate: ['/reports'],
    onSuccess: () => {
      toast.success('Report deleted');
      navigate('/reports');
    },
    onError: (e) => toast.error('Delete failed', errorMessage(e)),
  });
  const r = q.data;
  return (
    <>
      <PageHeader
        title={r?.title ?? 'Report'}
        icon={<FileText size={20} />}
        subtitle={
          <Link to="/reports">
            <ArrowLeft size={12} /> All reports
          </Link>
        }
        actions={
          r ? (
            <>
              <Button icon={<Download size={14} />} onClick={() => void downloadReport(r, (m) => toast.error('Download failed', m))}>
                Download
              </Button>
              {can('reports:write') ? (
                <ConfirmButton variant="ghost" icon={<Trash2 size={14} />} title="Delete report" message={`Delete report "${r.title}"?`} confirmLabel="Delete" onConfirm={() => del.mutateAsync()}>
                  Delete
                </ConfirmButton>
              ) : null}
            </>
          ) : null
        }
      />
      <QueryState query={q}>
        {(rep) => {
          const p = rep.params ?? {};
          return (
            <div className="split">
              <Panel>
                <Content report={rep} />
              </Panel>
              <Panel title="Report">
                <KeyValue
                  items={[
                    ['Kind', REPORT_KIND_LABEL[rep.kind] ?? humanize(rep.kind)],
                    ['Format', <span className="mono" key="f">{rep.format}</span>],
                    ['Created', <Time value={rep.created_at} absolute key="c" />],
                    ['Created by', rep.created_by_name ?? null],
                    ['Size', rep.size != null ? `${formatReportSize(rep.size)} (${formatNumber(rep.size)} characters)` : null],
                    ['Incident', p.incident_id ? <IncidentRef id={p.incident_id} key="i" /> : null],
                    ['System', p.system_id ? <SystemRef id={p.system_id} key="s" /> : rep.kind === 'incident' ? null : 'All systems'],
                    ['Period', p.from && p.to ? <span key="p"><Time value={p.from} absolute /> – <Time value={p.to} absolute /></span> : null],
                    [
                      'AI narrative',
                      rep.ai_generated ? (
                        <Badge tone="info" key="a">{rep.ai_model || 'AI-generated'}</Badge>
                      ) : p.use_ai ? (
                        'Requested, not included (reason in the report)'
                      ) : (
                        'Not requested'
                      ),
                    ],
                    ['Audience', p.audience ?? null],
                  ]}
                />
              </Panel>
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
