import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import { ArrowLeft, CheckCircle2, FlaskConical, RotateCcw, Save, ShieldAlert, Trash2 } from 'lucide-react';
import { api, ApiError, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { DetectionRule, EventRow, IliosEvent, OsFamily, RuleDiagnostic, RuleTestDetection, RuleTestResult, RuleValidation } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, SystemSelect, useAgents } from '../../components/filters';
import { CodeBlock } from '../../components/JsonView';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { AgentRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, InlineError, Input, KeyValue, PageHeader, Panel, Select, Stat, Switch, Tags, Term } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { useMediaQuery } from '../../lib/useMediaQuery';
import { RuleFieldPanel } from './RuleFieldPanel';
import { RuleFitPanel } from './RuleFitPanel';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { testSentence } from './ruleFit';
import './ruleEditor.css';
import { ruleYamlFromEvent } from './ruleFromEvent';
import { RuleTemplatePicker } from './RuleTemplatePicker';
import { RULE_TEMPLATE, RULE_TEMPLATES, type RuleTemplate } from './ruleTemplates';
import { RuleStateBadges, SourceBadge } from './SourceBadge';
import { useUnsavedGuard } from './ruleUnsavedGuard';
import { t, tc, tid, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';

// The starting point of a new rule is the first template (see ruleTemplates.ts).
export { RULE_TEMPLATE };

/** What `GET /events/{id}` returns: the event itself or a row that carries it in `data`. */
function eventFromResponse(r: IliosEvent | (EventRow & { data?: IliosEvent }) | undefined): IliosEvent | null {
  if (!r) return null;
  const row = r as EventRow;
  if (row.data && typeof row.data === 'object' && 'category' in row.data) return row.data;
  return 'category' in r && 'action' in r ? (r as IliosEvent) : null;
}

/** Dry-run windows; the server allows at most `rules.test_max_range_days` (7). */
const TEST_RANGES = [
  { value: '1h', label: t('Last hour') },
  { value: '6h', label: t('Last 6 hours') },
  { value: '24h', label: t('Last 24 hours') },
  { value: '7d', label: t('Last 7 days') },
];

/** `details.errors = [{line?, column?, message}]` of a 422 rule error. */
export function diagnosticsFromError(e: unknown): RuleDiagnostic[] {
  if (!(e instanceof ApiError) || !e.details) return [];
  const list = e.details.errors;
  if (!Array.isArray(list)) return [];
  return list
    .map((x): RuleDiagnostic => {
      const o = x && typeof x === 'object' ? (x as Record<string, unknown>) : { message: String(x) };
      return {
        line: typeof o.line === 'number' ? o.line : null,
        column: typeof o.column === 'number' ? o.column : null,
        message: String(o.message ?? ''),
      };
    })
    .filter((x) => x.message);
}

function DiagnosticList({ diags, onJump }: { diags: RuleDiagnostic[]; onJump: (line: number, col?: number | null) => void }) {
  if (diags.length === 0) return null;
  return (
    <ul className="stack-sm" style={{ listStyle: 'none', padding: 0, margin: 0 }} aria-label={t('Rule diagnostics')}>
      {diags.map((e, i) => (
        <li key={i} className="inline-error">
          {e.line ? (
            <button type="button" className="btn btn-ghost btn-sm mono" onClick={() => onJump(e.line as number, e.column)} title={t('Go to line')}>
              {t('line {position}', { position: e.column ? `${e.line}:${e.column}` : e.line })}
            </button>
          ) : null}{' '}
          {tServer(e.message)}
        </li>
      ))}
    </ul>
  );
}

type DiagSource = 'validate' | 'save' | 'test';

export default function RuleEditorPage() {
  // from 2400 px the field reference has its own column; below that it sits under the editor, where the YAML is
  const wide = useMediaQuery('(min-width: 2400px)');
  const { id } = useParams();
  const isNew = !id;
  const navigate = useNavigate();
  const toast = useToast();
  const { can } = useAuth();
  const canWrite = can('rules:write');
  const ta = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLDivElement>(null);

  const rule = useApiQuery<DetectionRule>(id ? `/rules/${encodeURIComponent(id)}` : null, undefined, { placeholderData: undefined });
  // "Create rule from this event": the drawer passes the event in the router state; `?event=<id>` is the fallback
  const location = useLocation();
  const [search] = useSearchParams();
  const stateEvent = (location.state as { event?: IliosEvent } | null)?.event ?? null;
  // where the user came from: the rules list's query string (filters, tab), so "All rules" and the
  // redirects after save/delete return to the same filtered list
  const rawListSearch = (location.state as { rulesSearch?: unknown } | null)?.rulesSearch;
  const listSearch = typeof rawListSearch === 'string' && rawListSearch.startsWith('?') ? rawListSearch : '';
  const listHref = `/rules${listSearch}`;
  const eventId = isNew && !stateEvent ? search.get('event') : null;
  const fetchedEvent = useApiQuery<IliosEvent | (EventRow & { data?: IliosEvent })>(eventId ? `/events/${encodeURIComponent(eventId)}` : null, undefined, { retry: false });
  const seedEvent = stateEvent ?? eventFromResponse(fetchedEvent.data);
  const [yaml, setYaml] = useState(() => (!isNew ? '' : stateEvent ? ruleYamlFromEvent(stateEvent) : RULE_TEMPLATE));
  const [dirty, setDirty] = useState(false);
  // the content differs from what a template or an event produced: picking a template needs a confirmation
  const [edited, setEdited] = useState(false);
  const [templateId, setTemplateId] = useState<string | null>(() => (isNew && !stateEvent && !eventId ? (RULE_TEMPLATES[0] as RuleTemplate).id : null));
  const seeded = useRef(stateEvent !== null);
  useEffect(() => {
    if (!seedEvent || seeded.current) return;
    seeded.current = true;
    setYaml(ruleYamlFromEvent(seedEvent));
    setTemplateId(null);
  }, [seedEvent]);
  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [range, setRange] = useState('24h');
  // the window the shown result was computed for (the form may have changed since)
  const [ranRange, setRanRange] = useState('24h');
  const [systemId, setSystemId] = useState('');
  const [agentId, setAgentId] = useState('');
  const [limit, setLimit] = useState('');
  const [diag, setDiag] = useState<{ source: DiagSource; yaml: string; items: RuleDiagnostic[]; valid: boolean } | null>(null);
  const { agents } = useAgents();
  const agentOs = useMemo(() => new Map<string, { os: OsFamily; name: string }>(agents.map((a) => [a.id, { os: a.os_family, name: a.name || a.hostname }])), [agents]);

  const loadedKey = rule.data ? `${rule.data.id}:${rule.data.version}` : '';
  useEffect(() => {
    if (rule.data && !dirty) setYaml(rule.data.yaml ?? '');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadedKey]);

  const validate = useApiMutation((y: string) => api.post<RuleValidation>('/rules/validate', { yaml: y }), {
    onSuccess: (r, y) => setDiag({ source: 'validate', yaml: y, items: r.errors ?? [], valid: r.valid }),
  });
  // No automatic validation: every call to /rules/validate writes an audit entry on the server.
  // The rule is checked when the user presses Validate, and by the server when saving (a refused
  // save returns the same diagnostics).
  const allowNext = useUnsavedGuard(dirty && canWrite);

  const test = useApiMutation(
    () =>
      api.post<RuleTestResult>('/rules/test', {
        yaml,
        range,
        system_id: systemId || undefined,
        agent_id: agentId || undefined,
        limit: Number(limit) > 0 ? Number(limit) : undefined,
      }),
    {
      onSuccess: () => setRanRange(range),
      onError: (e) => {
        const items = diagnosticsFromError(e);
        if (items.length) setDiag({ source: 'test', yaml, items, valid: false });
      },
    },
  );
  const save = useApiMutation(
    (y: string) => (isNew ? api.post<DetectionRule>('/rules', { yaml: y }) : api.put<DetectionRule>(`/rules/${encodeURIComponent(id as string)}`, { yaml: y })),
    {
      invalidate: ['/rules', '/pipeline'],
      onSuccess: (r) => {
        setDirty(false);
        setDiag(null);
        toast.success(isNew ? t('Rule created') : r.overridden ? t('Rule saved (built-in rule now overridden)') : t('Rule saved'));
        if (isNew && r?.id) {
          allowNext();
          navigate(`/rules/${encodeURIComponent(r.id)}`, { replace: true, state: listSearch ? { rulesSearch: listSearch } : undefined });
        }
      },
      onError: (e, y) => {
        const items = diagnosticsFromError(e);
        if (items.length) setDiag({ source: 'save', yaml: y, items, valid: false });
      },
    },
  );
  const toggle = useApiMutation((enable: boolean) => api.post<DetectionRule>(`/rules/${encodeURIComponent(id as string)}/${enable ? 'enable' : 'disable'}`), {
    invalidate: ['/rules', '/pipeline'],
    onSuccess: (r) => toast.success(r.enabled ? t('Rule enabled') : t('Rule disabled')),
    onError: (e) => toast.error(t('Could not change rule state'), errorMessage(e)),
  });
  const reset = useApiMutation(() => api.post<DetectionRule>(`/rules/${encodeURIComponent(id as string)}/reset`), {
    invalidate: ['/rules', '/pipeline'],
    onSuccess: (r) => {
      setDirty(false);
      setDiag(null);
      setYaml(r.yaml);
      toast.success(t('Rule reset to the shipped version'));
    },
    onError: (e) => toast.error(t('Reset failed'), errorMessage(e)),
  });
  const del = useApiMutation(() => api.del(`/rules/${encodeURIComponent(id as string)}`), {
    invalidate: ['/rules', '/suppressions', '/pipeline'],
    onSuccess: () => {
      toast.success(t('Rule deleted'));
      allowNext();
      navigate(listHref);
    },
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });

  /** Throw away the edits: back to the saved text (or, for a new rule, to its starting point). */
  function discardChanges() {
    const base = isNew
      ? templateId === null && seedEvent
        ? ruleYamlFromEvent(seedEvent)
        : (RULE_TEMPLATES.find((template) => template.id === templateId)?.yaml ?? RULE_TEMPLATE)
      : (rule.data?.yaml ?? '');
    setYaml(base);
    setDirty(false);
    setEdited(false);
    setDiag(null);
    save.reset();
  }

  function jumpTo(line: number, col?: number | null) {
    const el = ta.current;
    if (!el) return;
    const lines = el.value.split('\n');
    let pos = 0;
    for (let i = 0; i < Math.min(line - 1, lines.length); i++) pos += (lines[i]?.length ?? 0) + 1;
    const len = lines[line - 1]?.length ?? 0;
    el.focus();
    if (col && col > 0) el.setSelectionRange(pos + Math.min(col - 1, len), pos + len);
    else el.setSelectionRange(pos, pos + len);
    const lh = parseFloat(getComputedStyle(el).lineHeight) || 18;
    el.scrollTop = Math.max(0, (line - 4) * lh);
    if (gutter.current) gutter.current.scrollTop = el.scrollTop;
    setCursor({ line, col: col ?? 1 });
  }

  function updateCursor() {
    const el = ta.current;
    if (!el) return;
    const before = el.value.slice(0, el.selectionStart);
    const parts = before.split('\n');
    setCursor({ line: parts.length, col: (parts[parts.length - 1]?.length ?? 0) + 1 });
  }

  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.currentTarget.readOnly) {
      e.preventDefault();
      const el = e.currentTarget;
      const s = el.selectionStart;
      const next = `${el.value.slice(0, s)}  ${el.value.slice(el.selectionEnd)}`;
      setYaml(next);
      setDirty(true);
      setEdited(true);
      requestAnimationFrame(() => el.setSelectionRange(s + 2, s + 2));
    }
    if ((e.ctrlKey || e.metaKey) && e.key === 's' && canWrite) {
      e.preventDefault();
      if (isNew || dirty) save.mutate(yaml);
    }
  }

  const r = rule.data;
  const readOnly = !canWrite;
  const lineCount = yaml.split('\n').length;
  const diagItems = useMemo(() => diag?.items ?? [], [diag]);
  const stale = diag !== null && diag.yaml !== yaml;
  const errLines = useMemo(() => {
    const m = new Map<number, string[]>();
    if (stale) return m;
    for (const d of diagItems) if (d.line) m.set(d.line, [...(m.get(d.line) ?? []), d.message]);
    return m;
  }, [diagItems, stale]);

  const detCols: Column<RuleTestDetection>[] = [
    { id: 'ts', header: t('Time'), width: 110, sortValue: (d) => d.ts, cell: (d) => <Time value={d.ts} /> },
    { id: 'sev', header: t('Severity'), width: 90, cell: (d) => <SeverityBadge value={d.severity} compact /> },
    {
      id: 'title',
      header: t('Title'),
      cell: (d) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{d.title || d.rule_name}</div>
          {d.summary ? <div className="small muted truncate">{d.summary}</div> : null}
        </div>
      ),
    },
    {
      id: 'host',
      header: t('Host'),
      cell: (d) => {
        const a = d.agent_id ? agentOs.get(d.agent_id) : undefined;
        return (
          <div style={{ minWidth: 0 }}>
            {d.agent_id ? <AgentRef id={d.agent_id} name={a?.name} os={a?.os ?? null} /> : null}
            <div className="mono small muted truncate">{d.host || '—'}</div>
          </div>
        );
      },
    },
    { id: 'events', header: t('Events'), align: 'right', width: 70, cell: (d) => <span className="mono">{d.event_ids.length}</span> },
  ];

  if (!isNew && !r) {
    return (
      <>
        <PageHeader title={t('Detection rule')} icon={<ShieldAlert size={20} />} />
        <QueryState query={rule}>{() => null}</QueryState>
      </>
    );
  }

  const res = test.data;
  return (
    <>
      <PageHeader
        title={isNew ? t('New detection rule') : r?.name ?? id}
        icon={<ShieldAlert size={20} />}
        subtitle={
          <span className="row">
            <Link to={listHref}>
              <ArrowLeft size={12} />{' '}{t('All rules')}
            </Link>
            {r ? <span className="mono faint">{r.id}</span> : null}
            {r ? <RuleStateBadges rule={r} /> : null}
            {dirty ? <Badge tone="warn">{t('Unsaved changes')}</Badge> : null}
          </span>
        }
        actions={
          <>
            <PageGuideTrigger id="page-rule-editor" />
            <Button icon={<CheckCircle2 size={14} />} loading={validate.isPending} onClick={() => validate.mutate(yaml)} disabled={!yaml.trim()}>
              {t('Validate')}
            </Button>
            {canWrite && r?.source === 'builtin' && !r.overridden ? (
              <span className="small muted rule-override-hint">
                {t('An override is your edited copy of a built-in rule: it replaces the built-in until you reset it to the shipped version.')}
              </span>
            ) : null}
            {canWrite ? (
              <Button variant="ghost" disabled={!dirty || save.isPending} onClick={discardChanges}>
                {t('Discard changes')}
              </Button>
            ) : null}
            {canWrite ? (
              <Button variant="primary" icon={<Save size={14} />} loading={save.isPending} disabled={!yaml.trim() || (!isNew && !dirty)} onClick={() => save.mutate(yaml)}>
                {isNew ? t('Create rule') : r?.source === 'builtin' && !r.overridden ? t('Save override') : t('Save')}
              </Button>
            ) : null}
          </>
        }
      />
      <PageGuide id="page-rule-editor" title={t('How to write a rule')}>
        <p>
          {t('A rule is YAML with a condition under detect:. Start from a template, change the names and values, then press Validate. “How this rule fits” shows which data source it needs and who is told; Run test tries it on your stored events without creating anything.')}
        </p>
      </PageGuide>
      {readOnly ? (
        <div className="banner banner-info">
          <T text="Read-only: your role does not include <code>rules:write</code>. You can still validate and dry-run the rule." tags={{ code: (c) => <code>{c}</code> }} />
        </div>
      ) : null}
      {r?.load_errors?.length ? (
        <div className="banner banner-error" role="alert">
          {t('The detection engine rejected the stored version of this rule; it is not evaluated until fixed.')}
          <DiagnosticList diags={r.load_errors} onJump={jumpTo} />
        </div>
      ) : null}
      <div className="rule-grid">
        <div className="stack rg-editor">
          {isNew && canWrite ? (
            <RuleTemplatePicker
              activeId={templateId}
              edited={edited || seedEvent !== null}
              onPick={(template) => {
                setYaml(template.yaml);
                setTemplateId(template.id);
                setEdited(false);
                setDirty(false);
                setDiag(null);
                seeded.current = true;
              }}
            />
          ) : null}
          <Panel
            title={t('Rule definition (YAML)')}
            actions={
              <span className="row small">
                {validate.isPending ? <span className="faint">{t('checking…')}</span> : null}
                <span className="mono faint">
                  {t('Ln {line}, Col {col}', { line: cursor.line, col: cursor.col })}
                </span>
              </span>
            }
          >
            <div className="code-editor-wrap">
              <div className="code-gutter" ref={gutter} aria-hidden="true">
                {Array.from({ length: lineCount }, (_, i) => {
                  const msgs = errLines.get(i + 1);
                  return (
                    <div key={i} className={msgs ? 'gl-err' : undefined} title={msgs?.map(tServer).join('\n')} data-testid={msgs ? `gutter-error-${i + 1}` : undefined}>
                      {i + 1}
                    </div>
                  );
                })}
              </div>
              <textarea
                ref={ta}
                className="input textarea code-editor"
                aria-label={t('Rule YAML')}
                aria-invalid={errLines.size > 0 || undefined}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                wrap="off"
                readOnly={readOnly}
                value={yaml}
                rows={24}
                onChange={(e) => {
                  setYaml(e.target.value);
                  setDirty(true);
                  setEdited(true);
                }}
                onScroll={(e) => {
                  if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
                }}
                onKeyDown={onKeyDown}
                onKeyUp={updateCursor}
                onClick={updateCursor}
              />
            </div>
            <div className="stack-sm" style={{ marginTop: 10 }}>
              {diag && !stale ? (
                diag.valid ? (
                  <div className="banner banner-good" role="status">
                    {t('Valid rule (syntax, semantics and embedded tests).')}
                  </div>
                ) : (
                  <div className="banner banner-error" role="alert">
                    {diag.source === 'save'
                      ? tn(diagItems.length, 'Not saved: the rule is not valid ({n} problem).', 'Not saved: the rule is not valid ({n} problems).')
                      : diag.source === 'test'
                        ? tn(diagItems.length, 'Dry-run refused: the rule is not valid ({n} problem).', 'Dry-run refused: the rule is not valid ({n} problems).')
                        : tn(diagItems.length, 'The rule is not valid ({n} problem).', 'The rule is not valid ({n} problems).')}
                  </div>
                )
              ) : null}
              {diag && stale && !diag.valid ? <div className="small muted">{t('Diagnostics below refer to an earlier version of the text.')}</div> : null}
              {diag && !diag.valid ? <DiagnosticList diags={diagItems} onJump={jumpTo} /> : null}
              {validate.error ? <InlineError error={validate.error} /> : null}
              {save.error && diagnosticsFromError(save.error).length === 0 ? <InlineError error={save.error} /> : null}
            </div>
          </Panel>
          {wide ? null : <RuleFieldPanel />}
        </div>

        <div className="stack rg-fit">
          <RuleFitPanel yaml={yaml} agents={agents} title={r?.name} />
        </div>

        <div className="stack rg-test">
          <Panel
            title={t('Dry-run test')}
            actions={
              <Button size="sm" icon={<FlaskConical size={13} />} loading={test.isPending} disabled={!yaml.trim()} onClick={() => test.mutate()}>
                {t('Run test')}
              </Button>
            }
          >
            <p className="muted small rule-prose" style={{ marginTop: 0 }}>
              {t('Evaluates the current editor content against stored events (newest first) without creating detections or incidents. At most 7 days and the server\'s event limit per run.')}
            </p>
            <div className="row" style={{ marginBottom: 10, alignItems: 'flex-end' }}>
              <Field label={t('Window')} htmlFor="rt-range">
                <Select id="rt-range" value={range} onChange={(e) => setRange(e.target.value)} options={TEST_RANGES} />
              </Field>
              <Field label={t('System')} htmlFor="rt-sys">
                <SystemSelect id="rt-sys" value={systemId} onChange={(v) => { setSystemId(v); setAgentId(''); }} />
              </Field>
              <Field label={t('Agent')} htmlFor="rt-agent">
                <AgentSelect id="rt-agent" value={agentId} systemId={systemId || undefined} onChange={setAgentId} />
              </Field>
              <Field label={t('Max events scanned')} htmlFor="rt-limit" hint={t('Empty = server limit.')}>
                <Input id="rt-limit" type="number" min={1} value={limit} onChange={(e) => setLimit(e.target.value)} style={{ width: 130 }} />
              </Field>
            </div>
            {test.error?.isBusy ? (
              <ErrorPanel error={test.error} compact onRetry={() => test.mutate()} />
            ) : test.error && diagnosticsFromError(test.error).length === 0 ? (
              <InlineError error={test.error} />
            ) : null}
            {res ? (
              <div className="stack-sm">
                <p className="rule-test-sentence" role="status">
                  {testSentence(res, ranRange)}
                </p>
                <div className="grid-3">
                  <Stat
                    label={t('Events scanned')}
                    value={formatNumber(res.events_scanned)}
                    hint={res.events_unreadable ? tn(res.events_unreadable, '{n} unreadable', '{n} unreadable') : `${formatNumber(res.duration_ms)} ms`}
                  />
                  <Stat label={t('Detections')} value={formatNumber(res.detection_count)} tone={res.detection_count ? 'warn' : 'good'} />
                  <Stat label={t('Window')} value={<Time value={res.from} />} hint={<T text="to {time}" values={{ time: <Time value={res.to} /> }} />} />
                </div>
                {res.truncated ? (
                  <div className="banner banner-warn" role="status">
                    {tn(
                      res.limit,
                      'The scan stopped at {n} event; older events in this window were not evaluated. Narrow the window or filter by system/agent.',
                      'The scan stopped at {n} events; older events in this window were not evaluated. Narrow the window or filter by system/agent.',
                    )}
                  </div>
                ) : null}
                {res.detection_count > res.detections.length ? (
                  <div className="small muted">
                    {tn(res.detection_count, 'Showing the first {shown} of {n} detection.', 'Showing the first {shown} of {n} detections.', { shown: formatNumber(res.detections.length) })}
                  </div>
                ) : null}
                <DataTable
                  columns={detCols}
                  rows={res.detections}
                  rowKey={(d) => d.id}
                  defaultSort={{ key: 'ts', dir: 'desc' }}
                  empty={t('The rule produced no detections in this window.')}
                  dense
                />
              </div>
            ) : null}
          </Panel>
        </div>

        <div className="stack rg-side">
          {r ? (
            <Panel title={t('Rule')}>
              <KeyValue
                items={[
                  [t('Source'), <SourceBadge source={r.source} key="s" />],
                  [t('Kind'), r.kind ? tid(`rulekind.${r.kind}`, humanize(r.kind)) : null],
                  [t('Severity'), <SeverityBadge value={r.severity} key="v" />],
                  ['OS', r.os ? <OsBadge os={r.os} /> : tc('system', 'Any')],
                  [t('Category'), r.category ? tid(`word.${r.category}`, r.category) : null],
                  ['MITRE', <Tags tags={r.mitre} key="m" />],
                  [t('Tags'), <Tags tags={r.tags} key="t" />],
                  [t('Version'), <span className="mono" key="ver">{r.version}</span>],
                  [<Term help={t('How many times this rule has raised a detection.')} key="ht">{t('Hits')}</Term>, <span className="mono" key="h">{formatNumber(r.hit_count)}</span>],
                  [t('Last hit'), <Time value={r.last_hit_at} key="lh" />],
                  [t('Created'), <Time value={r.created_at} absolute key="c" />],
                  [t('Updated'), <Time value={r.updated_at} absolute key="u" />],
                ]}
              />
              {r.description ? <p className="muted">{r.description}</p> : null}
              <hr className="divider" />
              <Switch
                checked={r.enabled}
                disabled={!canWrite || toggle.isPending}
                onChange={(v) => toggle.mutate(v)}
                label={tc('rule', 'Enabled')}
                hint={t('A rule that is off is not evaluated. Saving the YAML does not change this switch.')}
              />
              {canWrite ? (
                <div className="stack-sm" style={{ marginTop: 12 }}>
                  {r.source !== 'builtin' ? (
                    <ConfirmButton
                      variant="danger"
                      icon={<Trash2 size={14} />}
                      title={t('Delete rule')}
                      message={
                        <>
                          <T text="Delete rule {id} permanently? Suppressions that reference it are removed too; past detections and incidents are kept." values={{ id: <code>{r.id}</code> }} />
                        </>
                      }
                      confirmLabel={t('Delete rule')}
                      onConfirm={() => del.mutateAsync()}
                    >
                      {t('Delete rule')}
                    </ConfirmButton>
                  ) : (
                    <>
                      <p className="field-hint" style={{ margin: 0 }}>
                        {t('Built-in rules cannot be deleted. Turn the rule off, or save an edited version to override it.')}
                      </p>
                      {r.overridden && r.builtin_yaml ? (
                        <ConfirmButton
                          icon={<RotateCcw size={14} />}
                          title={t('Reset to shipped version')}
                          message={t('Replace the local override with the version shipped in the rule pack? Your edits are discarded; the enabled state is kept.')}
                          confirmLabel={t('Reset rule')}
                          confirmVariant="primary"
                          loading={reset.isPending}
                          onConfirm={() => reset.mutateAsync()}
                        >
                          {t('Reset to shipped version')}
                        </ConfirmButton>
                      ) : null}
                    </>
                  )}
                </div>
              ) : null}
            </Panel>
          ) : (
            <Panel title={t('Authoring')}>
              <p className="muted small" style={{ marginTop: 0 }}>
                <T text="Start from a template or edit the YAML directly. Press <b>Validate</b> to have the server check the rule (syntax, conditions and the embedded <code>tests</code>); saving checks it too. <b>Run test</b> tries it against your stored events without creating alerts. The rule is stored only when you create it." tags={{ b: (c) => <strong>{c}</strong>, code: (c) => <code>{c}</code> }} />
              </p>
              <p className="muted small">{t('Shortcuts: Tab inserts two spaces, Ctrl+S saves.')}</p>
            </Panel>
          )}
          {wide ? <RuleFieldPanel /> : null}
          {r?.source === 'builtin' && r.overridden && r.builtin_yaml ? (
            <Panel title={t('Shipped version')}>
              <CodeBlock maxHeight={360}>{r.builtin_yaml}</CodeBlock>
            </Panel>
          ) : null}
        </div>
      </div>
    </>
  );
}
