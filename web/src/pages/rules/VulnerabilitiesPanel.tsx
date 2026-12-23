import { useState } from 'react';
import { Upload } from 'lucide-react';
import { api, asItems, errorMessage, totalOf } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { FINDING_STATUSES, type FindingStatus, type ListResponse, type OsvImportResult, type VulnerabilityAdvisory, type VulnerabilityFinding } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, SeveritySelect, SystemSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { AgentRef, SystemRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, InlineError, Modal, Panel, SearchInput, Select, Stat, Textarea, Toolbar } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { severityRank } from '../../lib/severity';
import { CappedCell } from './CappedCell';
import { OsvSyncPanel } from './OsvSyncPanel';
import { t, tc, tid, tn, tServer } from '../../i18n';

const statusLabel = (s: string) => tid(`finding.${s}`, humanize(s));
const STATUS_OPTIONS = FINDING_STATUSES.map((s) => ({ value: s, label: statusLabel(s) }));

function AdvisoryLink({ id, reference }: { id: string; reference: string }) {
  return reference && /^https?:\/\//.test(reference) ? (
    <a className="mono" href={reference} target="_blank" rel="noreferrer noopener">
      {id}
    </a>
  ) : (
    <span className="mono">{id}</span>
  );
}

function Findings() {
  const { can } = useAuth();
  const toast = useToast();
  const [f, setF] = useState({ system_id: '', agent_id: '', status: 'open', severity_min: '', q: '' });
  const q = useApiQuery<ListResponse<VulnerabilityFinding>>('/vulnerabilities/findings', { ...f, limit: 500 });
  const patch = useApiMutation(
    ({ id, status }: { id: string; status: FindingStatus }) => api.patch<{ id: string; status: FindingStatus }>(`/vulnerabilities/findings/${id}`, { status }),
    {
      invalidate: ['/vulnerabilities'],
      onSuccess: (r) => toast.success(t('Finding marked {status}', { status: tid(`finding.${r.status}`, r.status) })),
      onError: (e) => toast.error(t('Update failed'), errorMessage(e)),
    },
  );
  // PATCH /vulnerabilities/findings/{id} is guarded by incidents:write
  const canWrite = can('incidents:write');

  // Width budget (content width = viewport − 15px scrollbar − 232px sidebar − 46px padding/border):
  //   1280 → 987px, 1440 → 1147px, 1600 → 1307px. Fixed columns, cell padding (20px) included:
  //   Severity 90, Package 180, Installed 130, Fixed in 130, Status 120 = 650 → Advisory (cell-grow) 337 @1280.
  //   From 1440px (lg): Agent 220 → Advisory 277 @1440. From 1600px (xl): Last seen 90 → Advisory 347 @1600.
  const columns: Column<VulnerabilityFinding>[] = [
    {
      id: 'adv',
      header: t('Advisory'),
      className: 'cell-grow',
      sortValue: (r) => r.advisory_id,
      cell: (r) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">
            <AdvisoryLink id={r.advisory_id} reference={r.reference} />
          </div>
          {r.summary ? <div className="small muted truncate" title={r.summary}>{r.summary}</div> : null}
        </div>
      ),
    },
    { id: 'sev', header: t('Severity'), width: 90, nowrap: true, sortValue: (r) => severityRank(r.severity), cell: (r) => <SeverityBadge value={r.severity} compact /> },
    {
      id: 'pkg',
      header: t('Package'),
      width: 180,
      nowrap: true,
      sortValue: (r) => r.package,
      cell: (r) => (
        <div>
          <CappedCell mono max={160}>{r.package}</CappedCell>
          {r.ecosystem ? <CappedCell max={160}><span className="small faint">{r.ecosystem}</span></CappedCell> : null}
        </div>
      ),
    },
    { id: 'ver', header: tc('finding', 'Installed'), width: 130, nowrap: true, cell: (r) => <CappedCell mono max={110}>{r.installed_version}</CappedCell> },
    { id: 'fix', header: t('Fixed in'), width: 130, nowrap: true, hideBelow: 'sm', cell: (r) => <CappedCell mono max={110}>{r.fixed_version || '—'}</CappedCell> },
    {
      id: 'agent',
      header: t('Agent'),
      width: 220,
      nowrap: true,
      hideBelow: 'lg',
      sortValue: (r) => r.agent_name,
      cell: (r) => (
        <div style={{ minWidth: 0, maxWidth: 200, overflow: 'hidden' }}>
          <AgentRef id={r.agent_id} name={r.agent_name || r.hostname} os={r.os_family} />
          <div className="small muted truncate">
            <SystemRef id={r.system_id} name={r.system_name} />
          </div>
        </div>
      ),
    },
    { id: 'seen', header: tc('finding', 'Last seen'), width: 90, nowrap: true, hideBelow: 'xl', sortValue: (r) => r.last_seen, cell: (r) => <Time value={r.last_seen} /> },
    {
      id: 'status',
      header: t('Status'),
      width: 120,
      nowrap: true,
      cell: (r) =>
        canWrite ? (
          <Select
            aria-label={t('Status of {advisory} on {agent}', { advisory: r.advisory_id, agent: r.agent_name })}
            value={r.status}
            disabled={patch.isPending}
            onChange={(e) => patch.mutate({ id: r.id, status: e.target.value as FindingStatus })}
            options={STATUS_OPTIONS}
          />
        ) : (
          <Badge tone={r.status === 'open' ? 'warn' : 'muted'}>{statusLabel(r.status)}</Badge>
        ),
    },
  ];

  return (
    <Panel flush title={t('Findings')}>
      <div style={{ padding: '10px 14px 0' }}>
        <Toolbar>
          <SearchInput value={f.q} onChange={(v) => setF({ ...f, q: v })} placeholder={t('Package, advisory or summary…')} />
          <SystemSelect value={f.system_id} onChange={(v) => setF({ ...f, system_id: v, agent_id: '' })} />
          <AgentSelect value={f.agent_id} systemId={f.system_id || undefined} onChange={(v) => setF({ ...f, agent_id: v })} />
          <Select aria-label={t('Status')} value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })} placeholder={t('Any status')} options={STATUS_OPTIONS} />
          <SeveritySelect value={f.severity_min} onChange={(v) => setF({ ...f, severity_min: v })} />
        </Toolbar>
      </div>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable columns={columns} rows={asItems(d)} rowKey={(r) => r.id} defaultSort={{ key: 'sev', dir: 'desc' }} empty={t('No vulnerability findings match these filters.')} />
            <div className="small muted" style={{ padding: '8px 14px' }}>
              {tn(totalOf(d), '{n} finding', '{n} findings')}
              {totalOf(d) > asItems(d).length ? ` ${t('(first {shown} shown)', { shown: formatNumber(asItems(d).length) })}` : ''}
            </div>
          </>
        )}
      </QueryState>
    </Panel>
  );
}

function OsvImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [text, setText] = useState('');
  const [parseErr, setParseErr] = useState<string | null>(null);
  const imp = useApiMutation((body: unknown) => api.post<OsvImportResult>('/vulnerabilities/advisories/import', body), {
    invalidate: ['/vulnerabilities'],
  });
  function submit() {
    try {
      const parsed = JSON.parse(text) as unknown;
      setParseErr(null);
      imp.mutate(parsed);
    } catch {
      setParseErr(t('The content is not valid JSON.'));
    }
  }
  // a 422 lists the rejected entries in details.errors = [{index, message}]
  const errDetails = imp.error?.details?.errors;
  const rejected = imp.data?.errors ?? (Array.isArray(errDetails) ? (errDetails as OsvImportResult['errors']) : []);
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={t('Import OSV advisories')}
      description={t('Upload or paste OSV JSON (a single advisory object or an array). Advisories are matched against the software inventory reported by agents; matches become findings.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Close')}
          </Button>
          <Button variant="primary" icon={<Upload size={14} />} loading={imp.isPending} disabled={!text.trim()} onClick={submit}>
            {t('Import')}
          </Button>
        </>
      }
    >
      <div className="stack-sm">
        <input
          type="file"
          accept=".json,application/json"
          aria-label={t('OSV JSON file')}
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void file.text().then(setText);
          }}
        />
        <Textarea mono rows={12} aria-label={t('OSV JSON')} value={text} onChange={(e) => setText(e.target.value)} placeholder='{"id": "GHSA-…", "affected": [...]}' />
        {parseErr ? <InlineError error={parseErr} /> : null}
        {imp.error ? <InlineError error={imp.error} /> : null}
        {imp.data ? (
          <div className="grid-3">
            <Stat label={t('Advisories imported')} value={formatNumber(imp.data.imported)} tone="good" />
            <Stat label={t('Findings created')} value={formatNumber(imp.data.findings_created)} tone={imp.data.findings_created ? 'warn' : 'default'} />
            <Stat label={t('Entries rejected')} value={formatNumber(imp.data.errors.length)} tone={imp.data.errors.length ? 'bad' : 'default'} />
          </div>
        ) : null}
        {rejected.length ? (
          <ul className="stack-sm" style={{ listStyle: 'none', padding: 0, margin: 0 }} aria-label={t('Rejected entries')}>
            {rejected.map((e) => (
              <li key={e.index} className="inline-error">
                <span className="mono">{t('entry {n}', { n: e.index + 1 })}</span>: {tServer(e.message)}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </Modal>
  );
}

function Advisories() {
  const { can } = useAuth();
  const [search, setSearch] = useState('');
  const [sev, setSev] = useState('');
  const [importing, setImporting] = useState(false);
  const q = useApiQuery<ListResponse<VulnerabilityAdvisory>>('/vulnerabilities/advisories', { q: search, severity_min: sev, limit: 500 });
  // Width budget (content 987px @1280, 1147px @1440, 1307px @1600; cell padding included):
  //   Advisory 220, Severity 90, Package 180, Fixed in 130, Open findings 110 = 730 → Summary (cell-grow) 257 @1280.
  //   From 1440px (lg): Ecosystem 110 → Summary 307 @1440. From 1600px (xl): Published 90 + Imported 90 → Summary 287 @1600.
  const columns: Column<VulnerabilityAdvisory>[] = [
    { id: 'id', header: t('Advisory'), width: 220, nowrap: true, sortValue: (a) => a.id, cell: (a) => <CappedCell max={200} title={a.id}><AdvisoryLink id={a.id} reference={a.reference} /></CappedCell> },
    { id: 'sev', header: t('Severity'), width: 90, nowrap: true, sortValue: (a) => severityRank(a.severity), cell: (a) => <SeverityBadge value={a.severity} compact /> },
    { id: 'pkg', header: t('Package'), width: 180, nowrap: true, sortValue: (a) => a.package, cell: (a) => <CappedCell mono max={160}>{a.package}</CappedCell> },
    { id: 'eco', header: t('Ecosystem'), width: 110, nowrap: true, hideBelow: 'lg', cell: (a) => <CappedCell max={90}>{a.ecosystem || '—'}</CappedCell> },
    { id: 'fix', header: t('Fixed in'), width: 130, nowrap: true, hideBelow: 'sm', cell: (a) => <CappedCell mono max={110}>{a.fixed_version || '—'}</CappedCell> },
    { id: 'sum', header: t('Summary'), className: 'cell-grow', hideBelow: 'md', cell: (a) => <span className="truncate" title={a.summary}>{a.summary}</span> },
    {
      id: 'open',
      header: t('Open findings'),
      width: 110,
      nowrap: true,
      align: 'right',
      sortValue: (a) => a.open_findings,
      cell: (a) => <span className={a.open_findings ? 'mono' : 'mono muted'}>{formatNumber(a.open_findings)}</span>,
    },
    { id: 'pub', header: t('Published'), width: 90, nowrap: true, hideBelow: 'xl', sortValue: (a) => a.published_at ?? '', cell: (a) => <Time value={a.published_at} /> },
    { id: 'imp', header: t('Imported'), width: 90, nowrap: true, hideBelow: 'xl', sortValue: (a) => a.imported_at, cell: (a) => <Time value={a.imported_at} /> },
  ];
  return (
    <Panel
      flush
      title={t('Advisories')}
      actions={
        // import is guarded by rules:write
        can('rules:write') ? (
          <Button size="sm" icon={<Upload size={13} />} onClick={() => setImporting(true)}>
            {t('Import OSV')}
          </Button>
        ) : null
      }
    >
      <div style={{ padding: '10px 14px 0' }}>
        <Toolbar>
          <SearchInput value={search} onChange={setSearch} placeholder={t('Search advisories / packages…')} />
          <SeveritySelect value={sev} onChange={setSev} />
        </Toolbar>
      </div>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable
              columns={columns}
              rows={asItems(d)}
              rowKey={(a) => a.id}
              defaultSort={{ key: 'sev', dir: 'desc' }}
              empty={t('No advisories yet. Switch on the synchronisation above, or import a file.')}
            />
            <div className="small muted" style={{ padding: '8px 14px' }}>
              {tn(totalOf(d), '{n} advisory', '{n} advisories')}
              {totalOf(d) > asItems(d).length ? ` ${t('(first {shown} shown)', { shown: formatNumber(asItems(d).length) })}` : ''}
            </div>
          </>
        )}
      </QueryState>
      {importing ? <OsvImportDialog open onOpenChange={setImporting} /> : null}
    </Panel>
  );
}

export function VulnerabilitiesPanel() {
  const { can } = useAuth();
  return (
    <div className="stack">
      {can('rules:read') ? <OsvSyncPanel /> : null}
      <Findings />
      <Advisories />
    </div>
  );
}
