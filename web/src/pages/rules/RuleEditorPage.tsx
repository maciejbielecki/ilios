import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ArrowLeft, CheckCircle2, FlaskConical, RotateCcw, Save, ShieldAlert, Trash2 } from 'lucide-react';
import { api, ApiError, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { DetectionRule, OsFamily, RuleDiagnostic, RuleTestDetection, RuleTestResult, RuleValidation } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, SystemSelect, useAgents } from '../../components/filters';
import { CodeBlock } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { AgentRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, InlineError, Input, KeyValue, PageHeader, Panel, Select, Stat, Switch, Tags } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { RuleStateBadges, SourceBadge } from './SourceBadge';

/** Authoring skeleton in the format of crates/ilios-detect (validated against the server); not data. */
export const RULE_TEMPLATE = `# New detection rule (format: crates/ilios-detect). Validate checks it on the
# server; Run test evaluates it against stored events without storing anything.
id: custom-my-rule
name: My rule
description: What this rule detects and why it matters.
severity: medium
category: execution
# os: windows        # or linux; omit to evaluate events from both
title: "My rule matched on {{host}}"
summary: "{{process.user}} started {{process.cmdline}}"
mitre: []
tags: []
enabled: true
detect:
  match:
    category: process
    action: process_start
    process.name|basename: [example.exe]
tests:
  - name: matches example.exe
    expect: 1
    events:
      - {category: process, action: process_start, process: {name: example.exe}}
  - name: ignores other processes
    expect: 0
    events:
      - {category: process, action: process_start, process: {name: other.exe}}
`;

/** Dry-run windows; the server allows at most `rules.test_max_range_days` (7). */
const TEST_RANGES = [
  { value: '1h', label: 'Last hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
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
    <ul className="stack-sm" style={{ listStyle: 'none', padding: 0, margin: 0 }} aria-label="Rule diagnostics">
      {diags.map((e, i) => (
        <li key={i} className="inline-error">
          {e.line ? (
            <button type="button" className="btn btn-ghost btn-sm mono" onClick={() => onJump(e.line as number, e.column)} title="Go to line">
              line {e.line}
              {e.column ? `:${e.column}` : ''}
            </button>
          ) : null}{' '}
          {e.message}
        </li>
      ))}
    </ul>
  );
}

type DiagSource = 'validate' | 'save' | 'test';

export default function RuleEditorPage() {
  const { id } = useParams();
  const isNew = !id;
  const navigate = useNavigate();
  const toast = useToast();
  const { can } = useAuth();
  const canWrite = can('rules:write');
  const ta = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLDivElement>(null);

  const rule = useApiQuery<DetectionRule>(id ? `/rules/${encodeURIComponent(id)}` : null, undefined, { placeholderData: undefined });
  const [yaml, setYaml] = useState(isNew ? RULE_TEMPLATE : '');
  const [dirty, setDirty] = useState(false);
  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [range, setRange] = useState('24h');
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
  // live diagnostics: validate on the server shortly after the user stops typing
  useEffect(() => {
    if (!dirty && !isNew) return;
    if (!yaml.trim()) return;
    const t = setTimeout(() => validate.mutate(yaml), 700);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [yaml]);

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
        toast.success(isNew ? 'Rule created' : r.overridden ? 'Rule saved (built-in rule now overridden)' : 'Rule saved');
        if (isNew && r?.id) navigate(`/rules/${encodeURIComponent(r.id)}`, { replace: true });
      },
      onError: (e, y) => {
        const items = diagnosticsFromError(e);
        if (items.length) setDiag({ source: 'save', yaml: y, items, valid: false });
      },
    },
  );
  const toggle = useApiMutation((enable: boolean) => api.post<DetectionRule>(`/rules/${encodeURIComponent(id as string)}/${enable ? 'enable' : 'disable'}`), {
    invalidate: ['/rules', '/pipeline'],
    onSuccess: (r) => toast.success(r.enabled ? 'Rule enabled' : 'Rule disabled'),
    onError: (e) => toast.error('Could not change rule state', errorMessage(e)),
  });
  const reset = useApiMutation(() => api.post<DetectionRule>(`/rules/${encodeURIComponent(id as string)}/reset`), {
    invalidate: ['/rules', '/pipeline'],
    onSuccess: (r) => {
      setDirty(false);
      setDiag(null);
      setYaml(r.yaml);
      toast.success('Rule reset to the shipped version');
    },
    onError: (e) => toast.error('Reset failed', errorMessage(e)),
  });
  const del = useApiMutation(() => api.del(`/rules/${encodeURIComponent(id as string)}`), {
    invalidate: ['/rules', '/suppressions', '/pipeline'],
    onSuccess: () => {
      toast.success('Rule deleted');
      navigate('/rules');
    },
    onError: (e) => toast.error('Delete failed', errorMessage(e)),
  });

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
    { id: 'ts', header: 'Time', width: 110, sortValue: (d) => d.ts, cell: (d) => <Time value={d.ts} /> },
    { id: 'sev', header: 'Severity', width: 90, cell: (d) => <SeverityBadge value={d.severity} compact /> },
    {
      id: 'title',
      header: 'Title',
      cell: (d) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{d.title || d.rule_name}</div>
          {d.summary ? <div className="small muted truncate">{d.summary}</div> : null}
        </div>
      ),
    },
    {
      id: 'host',
      header: 'Host',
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
    { id: 'events', header: 'Events', align: 'right', width: 70, cell: (d) => <span className="mono">{d.event_ids.length}</span> },
  ];

  if (!isNew && !r) {
    return (
      <>
        <PageHeader title="Detection rule" icon={<ShieldAlert size={20} />} />
        <QueryState query={rule}>{() => null}</QueryState>
      </>
    );
  }

  const res = test.data;
  return (
    <>
      <PageHeader
        title={isNew ? 'New detection rule' : r?.name ?? id}
        icon={<ShieldAlert size={20} />}
        subtitle={
          <span className="row">
            <Link to="/rules">
              <ArrowLeft size={12} /> All rules
            </Link>
            {r ? <span className="mono faint">{r.id}</span> : null}
            {r ? <RuleStateBadges rule={r} /> : null}
            {dirty ? <Badge tone="warn">Unsaved changes</Badge> : null}
          </span>
        }
        actions={
          <>
            <Button icon={<CheckCircle2 size={14} />} loading={validate.isPending} onClick={() => validate.mutate(yaml)} disabled={!yaml.trim()}>
              Validate
            </Button>
            {canWrite ? (
              <Button variant="primary" icon={<Save size={14} />} loading={save.isPending} disabled={!yaml.trim() || (!isNew && !dirty)} onClick={() => save.mutate(yaml)}>
                {isNew ? 'Create rule' : r?.source === 'builtin' && !r.overridden ? 'Save override' : 'Save'}
              </Button>
            ) : null}
          </>
        }
      />
      {readOnly ? (
        <div className="banner banner-info">
          Read-only: your role does not include <code>rules:write</code>. You can still validate and dry-run the rule.
        </div>
      ) : null}
      {r?.load_errors?.length ? (
        <div className="banner banner-error" role="alert">
          The detection engine rejected the stored version of this rule; it is not evaluated until fixed.
          <DiagnosticList diags={r.load_errors} onJump={jumpTo} />
        </div>
      ) : null}
      <div className="split-wide">
        <div className="stack">
          <Panel
            title="Rule definition (YAML)"
            actions={
              <span className="row small">
                {validate.isPending ? <span className="faint">checking…</span> : null}
                <span className="mono faint">
                  Ln {cursor.line}, Col {cursor.col}
                </span>
              </span>
            }
          >
            <div className="code-editor-wrap">
              <div className="code-gutter" ref={gutter} aria-hidden="true">
                {Array.from({ length: lineCount }, (_, i) => {
                  const msgs = errLines.get(i + 1);
                  return (
                    <div key={i} className={msgs ? 'gl-err' : undefined} title={msgs?.join('\n')} data-testid={msgs ? `gutter-error-${i + 1}` : undefined}>
                      {i + 1}
                    </div>
                  );
                })}
              </div>
              <textarea
                ref={ta}
                className="input textarea code-editor"
                aria-label="Rule YAML"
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
                    Valid rule (syntax, semantics and embedded tests).
                  </div>
                ) : (
                  <div className="banner banner-error" role="alert">
                    {diag.source === 'save' ? 'Not saved: ' : diag.source === 'test' ? 'Dry-run refused: ' : ''}
                    the rule is not valid ({diagItems.length} problem{diagItems.length === 1 ? '' : 's'}).
                  </div>
                )
              ) : null}
              {diag && stale && !diag.valid ? <div className="small muted">Diagnostics below refer to an earlier version of the text.</div> : null}
              {diag && !diag.valid ? <DiagnosticList diags={diagItems} onJump={jumpTo} /> : null}
              {validate.error ? <InlineError error={validate.error} /> : null}
              {save.error && diagnosticsFromError(save.error).length === 0 ? <InlineError error={save.error} /> : null}
            </div>
          </Panel>

          <Panel
            title="Dry-run test"
            actions={
              <Button size="sm" icon={<FlaskConical size={13} />} loading={test.isPending} disabled={!yaml.trim()} onClick={() => test.mutate()}>
                Run test
              </Button>
            }
          >
            <p className="muted small" style={{ marginTop: 0 }}>
              Evaluates the current editor content against stored events (newest first) without creating detections or incidents. At most 7 days and the
              server&apos;s event limit per run.
            </p>
            <div className="row" style={{ marginBottom: 10, alignItems: 'flex-end' }}>
              <Field label="Window" htmlFor="rt-range">
                <Select id="rt-range" value={range} onChange={(e) => setRange(e.target.value)} options={TEST_RANGES} />
              </Field>
              <Field label="System" htmlFor="rt-sys">
                <SystemSelect id="rt-sys" value={systemId} onChange={(v) => { setSystemId(v); setAgentId(''); }} />
              </Field>
              <Field label="Agent" htmlFor="rt-agent">
                <AgentSelect id="rt-agent" value={agentId} systemId={systemId || undefined} onChange={setAgentId} />
              </Field>
              <Field label="Max events scanned" htmlFor="rt-limit" hint="Empty = server limit.">
                <Input id="rt-limit" type="number" min={1} value={limit} onChange={(e) => setLimit(e.target.value)} style={{ width: 130 }} />
              </Field>
            </div>
            {test.error && diagnosticsFromError(test.error).length === 0 ? <InlineError error={test.error} /> : null}
            {res ? (
              <div className="stack-sm">
                <div className="grid-3">
                  <Stat
                    label="Events scanned"
                    value={formatNumber(res.events_scanned)}
                    hint={res.events_unreadable ? `${formatNumber(res.events_unreadable)} unreadable` : `${formatNumber(res.duration_ms)} ms`}
                  />
                  <Stat label="Detections" value={formatNumber(res.detection_count)} tone={res.detection_count ? 'warn' : 'good'} />
                  <Stat label="Window" value={<Time value={res.from} />} hint={<>to <Time value={res.to} /></>} />
                </div>
                {res.truncated ? (
                  <div className="banner banner-warn" role="status">
                    The scan stopped at {formatNumber(res.limit)} events; older events in this window were not evaluated. Narrow the window or filter by system/agent.
                  </div>
                ) : null}
                {res.detection_count > res.detections.length ? (
                  <div className="small muted">
                    Showing the first {formatNumber(res.detections.length)} of {formatNumber(res.detection_count)} detections.
                  </div>
                ) : null}
                <DataTable
                  columns={detCols}
                  rows={res.detections}
                  rowKey={(d) => d.id}
                  defaultSort={{ key: 'ts', dir: 'desc' }}
                  empty="The rule produced no detections in this window."
                  dense
                />
              </div>
            ) : null}
          </Panel>
        </div>

        <div className="stack">
          {r ? (
            <Panel title="Rule">
              <KeyValue
                items={[
                  ['Source', <SourceBadge source={r.source} key="s" />],
                  ['Kind', r.kind ? humanize(r.kind) : null],
                  ['Severity', <SeverityBadge value={r.severity} key="v" />],
                  ['OS', r.os ? <OsBadge os={r.os} /> : 'Any'],
                  ['Category', r.category || null],
                  ['MITRE', <Tags tags={r.mitre} key="m" />],
                  ['Tags', <Tags tags={r.tags} key="t" />],
                  ['Version', <span className="mono" key="ver">{r.version}</span>],
                  ['Hits', <span className="mono" key="h">{formatNumber(r.hit_count)}</span>],
                  ['Last hit', <Time value={r.last_hit_at} key="lh" />],
                  ['Created', <Time value={r.created_at} absolute key="c" />],
                  ['Updated', <Time value={r.updated_at} absolute key="u" />],
                ]}
              />
              {r.description ? <p className="muted">{r.description}</p> : null}
              <hr className="divider" />
              <Switch
                checked={r.enabled}
                disabled={!canWrite || toggle.isPending}
                onChange={(v) => toggle.mutate(v)}
                label="Enabled"
                hint="Disabled rules are not evaluated. Saving never changes this switch (the YAML `enabled` key applies only at creation)."
              />
              {canWrite ? (
                <div className="stack-sm" style={{ marginTop: 12 }}>
                  {r.source !== 'builtin' ? (
                    <ConfirmButton
                      variant="danger"
                      icon={<Trash2 size={14} />}
                      title="Delete rule"
                      message={
                        <>
                          Delete rule <code>{r.id}</code> permanently? Suppressions that reference it are removed too; past detections and incidents are kept.
                        </>
                      }
                      confirmLabel="Delete rule"
                      onConfirm={() => del.mutateAsync()}
                    >
                      Delete rule
                    </ConfirmButton>
                  ) : (
                    <>
                      <p className="field-hint" style={{ margin: 0 }}>
                        Built-in rules cannot be deleted (server: <code>builtin_rule</code>). Disable the rule, or save an edited version to override it.
                      </p>
                      {r.overridden && r.builtin_yaml ? (
                        <ConfirmButton
                          icon={<RotateCcw size={14} />}
                          title="Reset to shipped version"
                          message="Replace the local override with the version shipped in the rule pack? Your edits are discarded; the enabled state is kept."
                          confirmLabel="Reset rule"
                          confirmVariant="primary"
                          loading={reset.isPending}
                          onConfirm={() => reset.mutateAsync()}
                        >
                          Reset to shipped version
                        </ConfirmButton>
                      ) : null}
                    </>
                  )}
                </div>
              ) : null}
            </Panel>
          ) : (
            <Panel title="Authoring">
              <p className="muted small" style={{ marginTop: 0 }}>
                Write the rule in YAML. The server checks it while you type (syntax, semantics and the embedded <code>tests</code>); <strong>Run test</strong>{' '}
                evaluates it against stored events. The rule is stored only when you create it.
              </p>
              <p className="muted small">Shortcuts: Tab inserts two spaces, Ctrl+S saves.</p>
            </Panel>
          )}
          {r?.source === 'builtin' && r.overridden && r.builtin_yaml ? (
            <Panel title="Shipped version">
              <CodeBlock maxHeight={360}>{r.builtin_yaml}</CodeBlock>
            </Panel>
          ) : null}
        </div>
      </div>
    </>
  );
}
