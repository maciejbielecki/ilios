import { useState } from 'react';
import { Plus, Trash2, Upload } from 'lucide-react';
import { api, asItems, errorMessage, totalOf } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { INDICATOR_KINDS, SEVERITIES, type IndicatorImportResult, type ListResponse, type ThreatIndicator } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { CappedCell } from './CappedCell';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, InlineError, Input, Modal, Panel, SearchInput, Select, Stat, Switch, Textarea, Toolbar } from '../../components/ui';
import { formatNumber, humanize, localInputToIso } from '../../lib/format';
import { SEVERITY_LABEL, severityRank } from '../../lib/severity';

const KIND_LABEL: Record<string, string> = {
  ip: 'IP address',
  cidr: 'CIDR range',
  domain: 'Domain',
  url: 'URL',
  sha256: 'SHA-256',
  process_name: 'Process name',
  file_path: 'File path',
};
const kindOptions = INDICATOR_KINDS.map((k) => ({ value: k, label: KIND_LABEL[k] ?? humanize(k) }));
const sevOptions = SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }));

function AddIndicatorDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [f, setF] = useState({ kind: 'ip', value: '', severity: 'high', source: 'manual', description: '', expires_at: '' });
  const save = useApiMutation(
    () =>
      api.post<ThreatIndicator>('/threat-indicators', {
        kind: f.kind,
        value: f.value.trim(),
        severity: f.severity,
        source: f.source.trim() || undefined,
        description: f.description || undefined,
        expires_at: localInputToIso(f.expires_at),
      }),
    {
      invalidate: ['/threat-indicators', '/pipeline'],
      onSuccess: () => {
        toast.success('Indicator added');
        onOpenChange(false);
      },
    },
  );
  const fe = save.error?.fieldErrors() ?? {};
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Add threat indicator"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={save.isPending} disabled={!f.value.trim()} onClick={() => save.mutate()}>
            Add
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Kind" htmlFor="ti-kind" required error={fe.kind}>
          <Select id="ti-kind" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} options={kindOptions} />
        </Field>
        <Field label="Severity" htmlFor="ti-sev">
          <Select id="ti-sev" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })} options={sevOptions} />
        </Field>
        <Field label="Value" htmlFor="ti-val" required className="full" error={fe.value}>
          <Input id="ti-val" mono value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} />
        </Field>
        <Field label="Source" htmlFor="ti-src" hint="Kind, value and source must be unique." error={fe.source}>
          <Input id="ti-src" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} />
        </Field>
        <Field label="Expires" htmlFor="ti-exp" hint="Empty = never.">
          <Input id="ti-exp" type="datetime-local" value={f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} />
        </Field>
        <Field label="Description" htmlFor="ti-desc" className="full">
          <Input id="ti-desc" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
        </Field>
      </div>
      {save.error && Object.keys(fe).length === 0 ? <InlineError error={save.error} /> : null}
    </Modal>
  );
}

const STATUS_TONE = { imported: 'good', duplicate: 'muted', invalid: 'bad' } as const;

function ImportResultView({ r }: { r: IndicatorImportResult }) {
  const [show, setShow] = useState<'problems' | 'all'>('problems');
  const rows = show === 'all' ? r.results : r.results.filter((x) => x.status !== 'imported');
  return (
    <div className="stack-sm" style={{ marginTop: 12 }} aria-label="Import result">
      <div className="grid-4">
        <Stat label="Imported" value={formatNumber(r.imported)} tone="good" hint={`of ${formatNumber(r.total)} values`} />
        <Stat label="Duplicates" value={formatNumber(r.duplicates)} />
        <Stat label="Invalid" value={formatNumber(r.invalid)} tone={r.invalid ? 'bad' : 'default'} />
        <Stat label="Skipped lines" value={formatNumber(r.skipped)} hint="empty or # comment" />
      </div>
      <div className="row">
        <Select
          aria-label="Show lines"
          value={show}
          onChange={(e) => setShow(e.target.value as 'problems' | 'all')}
          options={[
            { value: 'problems', label: 'Duplicates and invalid lines' },
            { value: 'all', label: 'All lines' },
          ]}
        />
        {r.results_truncated ? <span className="small muted">Per-line results were truncated by the server.</span> : null}
      </div>
      <DataTable
        dense
        maxHeight={260}
        columns={[
          { id: 'line', header: 'Line', width: 60, align: 'right', cell: (x) => <span className="mono">{x.line}</span> },
          { id: 'value', header: 'Value', cell: (x) => <span className="mono break">{x.value}</span> },
          { id: 'status', header: 'Result', width: 100, cell: (x) => <Badge tone={STATUS_TONE[x.status]}>{x.status}</Badge> },
          { id: 'msg', header: 'Message', cell: (x) => <span className="small">{x.message ?? ''}</span> },
        ]}
        rows={rows}
        rowKey={(x) => `${x.line}`}
        empty="Every value was imported."
      />
    </div>
  );
}

function ImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [f, setF] = useState({ kind: 'ip', source: '', severity: 'high', description: '', expires_at: '', values: '' });
  const imp = useApiMutation(
    () =>
      api.post<IndicatorImportResult>('/threat-indicators/import', {
        kind: f.kind,
        source: f.source.trim(),
        severity: f.severity,
        description: f.description || undefined,
        expires_at: localInputToIso(f.expires_at),
        values: f.values,
      }),
    { invalidate: ['/threat-indicators', '/pipeline'] },
  );
  const count = f.values.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#')).length;
  const fe = imp.error?.fieldErrors() ?? {};
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      wide
      title="Bulk import indicators"
      description="One value per line; empty lines and lines starting with # are skipped. Values already present for this source are reported as duplicates."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button variant="primary" icon={<Upload size={14} />} loading={imp.isPending} disabled={count === 0 || !f.source.trim()} onClick={() => imp.mutate()}>
            Import {count > 0 ? `${formatNumber(count)} value${count === 1 ? '' : 's'}` : ''}
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Kind" htmlFor="tii-kind" required error={fe.kind}>
          <Select id="tii-kind" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} options={kindOptions} />
        </Field>
        <Field label="Severity" htmlFor="tii-sev">
          <Select id="tii-sev" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })} options={sevOptions} />
        </Field>
        <Field label="Source / list name" htmlFor="tii-src" required error={fe.source}>
          <Input id="tii-src" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} placeholder="e.g. abuse-feed-2026-12" />
        </Field>
        <Field label="Expires" htmlFor="tii-exp" hint="Empty = never.">
          <Input id="tii-exp" type="datetime-local" value={f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} />
        </Field>
        <Field label="Description" htmlFor="tii-desc" className="full">
          <Input id="tii-desc" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
        </Field>
        <Field label="Values" htmlFor="tii-values" required className="full" hint="At most 100 000 values per import." error={fe.values}>
          <Textarea id="tii-values" mono rows={10} value={f.values} onChange={(e) => setF({ ...f, values: e.target.value })} />
        </Field>
      </div>
      {imp.error && Object.keys(fe).length === 0 ? <InlineError error={imp.error} /> : null}
      {imp.data ? <ImportResultView r={imp.data} /> : null}
    </Modal>
  );
}

export function IndicatorsPanel() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('rules:write');
  const [filter, setFilter] = useState({ q: '', kind: '', source: '', enabled: '' });
  const q = useApiQuery<ListResponse<ThreatIndicator>>('/threat-indicators', { ...filter, limit: 500 });
  const [adding, setAdding] = useState(false);
  const [importing, setImporting] = useState(false);
  const patch = useApiMutation(({ id, enabled }: { id: string; enabled: boolean }) => api.patch<ThreatIndicator>(`/threat-indicators/${id}`, { enabled }), {
    invalidate: ['/threat-indicators', '/pipeline'],
    onError: (e) => toast.error('Update failed', errorMessage(e)),
  });
  const del = useApiMutation((id: string) => api.del(`/threat-indicators/${id}`), {
    invalidate: ['/threat-indicators', '/pipeline'],
    onSuccess: () => toast.success('Indicator deleted'),
    onError: (e) => toast.error('Delete failed', errorMessage(e)),
  });

  // Width budget (content 987px @1280, 1147px @1440, 1307px @1600; cell padding included):
  //   Kind 120, Severity 90, Source 140, Hits 70, Enabled 76, delete 90 = 586 → Value (never narrower than 260px
  //   incl. padding, never wider than 420px) gets 401 @1280. From 1440px (lg): Last hit 90 + Expires 90 = 766 →
  //   Value 381 @1440. From 1600px (xl): Description (cell-grow) gets what Value's 260px minimum leaves:
  //   1307 - 766 - 260 = 281 @1600. Value wraps only past its width (hashes, URLs), the full value is in the title.
  const columns: Column<ThreatIndicator>[] = [
    { id: 'kind', header: 'Kind', width: 120, nowrap: true, sortValue: (i) => i.kind, cell: (i) => KIND_LABEL[i.kind] ?? humanize(i.kind) },
    { id: 'value', header: 'Value', sortValue: (i) => i.value, cell: (i) => <span className="mono" title={i.value} style={{ display: 'block', minWidth: 240, overflowWrap: 'anywhere' }}>{i.value}</span> },
    { id: 'sev', header: 'Severity', width: 90, nowrap: true, sortValue: (i) => severityRank(i.severity), cell: (i) => <SeverityBadge value={i.severity} compact /> },
    { id: 'source', header: 'Source', width: 140, nowrap: true, hideBelow: 'sm', sortValue: (i) => i.source, cell: (i) => <CappedCell max={120}>{i.source}</CappedCell> },
    { id: 'desc', header: 'Description', className: 'cell-grow', hideBelow: 'xl', cell: (i) => <span className="truncate muted" title={i.description || undefined}>{i.description || '—'}</span> },
    { id: 'hits', header: 'Hits', width: 70, nowrap: true, align: 'right', sortValue: (i) => i.hit_count, cell: (i) => <span className="mono">{formatNumber(i.hit_count)}</span> },
    { id: 'last', header: 'Last hit', width: 90, nowrap: true, hideBelow: 'lg', sortValue: (i) => i.last_hit_at ?? '', cell: (i) => <Time value={i.last_hit_at} /> },
    {
      id: 'exp',
      header: 'Expires',
      width: 90,
      nowrap: true,
      hideBelow: 'lg',
      cell: (i) => (i.expired ? <Badge tone="muted">Expired</Badge> : i.expires_at ? <Time value={i.expires_at} /> : <span className="muted">Never</span>),
    },
    {
      id: 'enabled',
      header: 'Enabled',
      width: 76,
      nowrap: true,
      cell: (i) => (
        <Switch checked={i.enabled} disabled={!canWrite || patch.isPending} label={<span className="sr-only">Enable {i.value}</span>} onChange={(v) => patch.mutate({ id: i.id, enabled: v })} />
      ),
    },
    {
      id: 'del',
      header: '',
      width: 90,
      nowrap: true,
      cell: (i) =>
        canWrite ? (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title="Delete indicator" message={<>Delete indicator <code>{i.value}</code>?</>} confirmLabel="Delete" onConfirm={() => del.mutateAsync(i.id)}>
            Delete
          </ConfirmButton>
        ) : null,
    },
  ];

  return (
    <Panel
      flush
      title="Threat indicators"
      actions={
        canWrite ? (
          <>
            <Button size="sm" icon={<Upload size={13} />} onClick={() => setImporting(true)}>
              Bulk import
            </Button>
            <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setAdding(true)}>
              Add indicator
            </Button>
          </>
        ) : null
      }
    >
      <div style={{ padding: '10px 14px 0' }}>
        <Toolbar>
          <SearchInput value={filter.q} onChange={(v) => setFilter({ ...filter, q: v })} placeholder="Search values and descriptions…" />
          <Select aria-label="Kind" value={filter.kind} onChange={(e) => setFilter({ ...filter, kind: e.target.value })} placeholder="Any kind" options={kindOptions} />
          <Input aria-label="Source" value={filter.source} onChange={(e) => setFilter({ ...filter, source: e.target.value })} placeholder="Exact source" style={{ width: 160 }} />
          <Select
            aria-label="Enabled"
            value={filter.enabled}
            onChange={(e) => setFilter({ ...filter, enabled: e.target.value })}
            placeholder="Enabled & disabled"
            options={[
              { value: 'true', label: 'Enabled only' },
              { value: 'false', label: 'Disabled only' },
            ]}
          />
        </Toolbar>
      </div>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable columns={columns} rows={asItems(d)} rowKey={(i) => i.id} defaultSort={{ key: 'sev', dir: 'desc' }} empty="No threat indicators." />
            <div className="small muted" style={{ padding: '8px 14px' }}>
              {formatNumber(totalOf(d))} indicator{totalOf(d) === 1 ? '' : 's'}
              {totalOf(d) > asItems(d).length ? ` (newest ${formatNumber(asItems(d).length)} shown; refine the filters)` : ''}
            </div>
          </>
        )}
      </QueryState>
      {adding ? <AddIndicatorDialog open onOpenChange={setAdding} /> : null}
      {importing ? <ImportDialog open onOpenChange={setImporting} /> : null}
    </Panel>
  );
}
