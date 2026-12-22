import { useMemo, useRef } from 'react';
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
import { Badge, Button, ConfirmButton, KeyValue, Page, PageHeader, Panel } from '../../components/ui';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { humanize } from '../../lib/format';
import { formatReportSize } from './size';
import '../../styles/settings.css';
import { downloadReport } from './download';
import { REPORT_KIND_LABEL } from './kinds';
import { reportHeadings, reportLead } from './outline';
import { Summary } from '../../components/Summary';
import { t, tn } from '../../i18n';

const GUIDE = 'page-report-view';

/** The report's own sections, as links that scroll the document to them. */
function Outline({ content, target }: { content: string; target: React.RefObject<HTMLDivElement | null> }) {
  const headings = useMemo(() => reportHeadings(content), [content]);
  if (headings.length === 0) return null;
  return (
    <Panel title={t('In this report')}>
      <nav aria-label={t('Sections of this report')}>
        <ol className="report-outline" role="list">
          {headings.map((h, i) => (
            <li key={i} style={{ paddingLeft: Math.max(0, h.level - 1) * 12 }}>
              <button
                type="button"
                className="report-outline-link"
                onClick={() => {
                  const el = target.current?.querySelectorAll<HTMLElement>('h2, h3, h4, h5, h6')[i];
                  if (!el) return;
                  // land in the text: a heading is focusable by script only, so keyboard and screen-reader users continue from it
                  el.tabIndex = -1;
                  el.focus({ preventScroll: true });
                  el.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
                }}
              >
                {h.text}
              </button>
            </li>
          ))}
        </ol>
      </nav>
    </Panel>
  );
}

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

  if (!content) return <p className="muted">{t('This report has no content.')}</p>;
  if (report.format === 'html') {
    // sandbox="" : no scripts, no same-origin access, no forms, no navigation
    return <iframe title={report.title} sandbox="" srcDoc={content} style={{ width: '100%', minHeight: '70vh', border: '1px solid var(--border)', borderRadius: 6, background: '#fff' }} />;
  }
  if (report.format === 'json') {
    return parsed?.ok ? <JsonView value={parsed.value} maxHeight="75vh" /> : <CodeBlock maxHeight="75vh">{content}</CodeBlock>;
  }
  return <Markdown source={content} />;
}

function ReportFacts({ rep }: { rep: Report }) {
  const p = rep.params ?? {};
  return (
    <Panel title={t('Report')}>
      <KeyValue
        items={[
          [t('Kind'), REPORT_KIND_LABEL[rep.kind] ?? humanize(rep.kind)],
          [t('Format'), <span className="mono" key="f">{rep.format}</span>],
          [t('Created'), <Time value={rep.created_at} absolute key="c" />],
          [t('Created by'), rep.created_by_name ?? null],
          [t('Size'), rep.size != null ? tn(rep.size, '{size} ({n} character)', '{size} ({n} characters)', { size: formatReportSize(rep.size) }) : null],
          [t('Incident'), p.incident_id ? <IncidentRef id={p.incident_id} key="i" /> : null],
          [t('System'), p.system_id ? <SystemRef id={p.system_id} key="s" /> : rep.kind === 'incident' ? null : t('All systems')],
          [t('Period'), p.from && p.to ? <span key="p"><Time value={p.from} absolute /> – <Time value={p.to} absolute /></span> : null],
          [
            t('AI narrative'),
            rep.ai_generated ? (
              <Badge tone="info" key="a">{rep.ai_model || t('AI-generated')}</Badge>
            ) : p.use_ai ? (
              t('Requested, not included (reason in the report)')
            ) : (
              t('Not requested')
            ),
          ],
          [t('Audience'), p.audience ?? null],
        ]}
      />
    </Panel>
  );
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
      toast.success(t('Report deleted'));
      navigate('/reports');
    },
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const r = q.data;
  const docRef = useRef<HTMLDivElement>(null);
  const rep = r;
  return (
    <Page
      width="reading"
      asideLabel={t('About this report')}
      aside={
        rep ? (
          <div className="stack">
            {rep.format === 'markdown' && rep.content ? <Outline content={rep.content} target={docRef} /> : null}
            <ReportFacts rep={rep} />
          </div>
        ) : undefined
      }
    >
      <PageHeader
        title={r?.title ?? t('Report')}
        icon={<FileText size={20} />}
        subtitle={
          <Link to="/reports">
            <ArrowLeft size={12} />{' '}{t('All reports')}
          </Link>
        }
        actions={
          r ? (
            <>
              <PageGuideTrigger id={GUIDE} />
              <Button icon={<Download size={14} />} onClick={() => void downloadReport(r, (m) => toast.error(t('Download failed'), m))}>
                {t('Download')}
              </Button>
              {can('reports:write') ? (
                <ConfirmButton variant="ghost" icon={<Trash2 size={14} />} title={t('Delete report')} message={t('Delete report "{title}"?', { title: r.title })} confirmLabel={t('Delete')} onConfirm={() => del.mutateAsync()}>
                  {t('Delete')}
                </ConfirmButton>
              ) : null}
            </>
          ) : null
        }
      />
      {r ? <Summary tone="neutral">{reportLead(r)}</Summary> : null}
      <PageGuide id={GUIDE} title={t('How to read a report')}>
        <p>
          {t('A report is a snapshot made from stored data when it was generated; it does not update. The sections of the report are listed beside it, and the facts about it (kind, period, who made it, whether an AI narrative was added) are under them.')}
        </p>
      </PageGuide>
      <QueryState query={q}>
        {(report) => (
          <Panel>
            <div ref={docRef} className="report-doc">
              <Content report={report} />
            </div>
          </Panel>
        )}
      </QueryState>
    </Page>
  );
}
