// Rules, import of Sigma rules in three steps: give the files, look at what ILIOS makes of them, then test the drafts on
// past events and switch on the good ones. What cannot be converted is listed by its reason.

import { useMemo, useRef, useState, type DragEvent } from 'react';
import { Link } from 'react-router';
import { ArrowLeft, FileUp, FlaskConical, Upload } from 'lucide-react';
import { api, ApiError, errorMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { SigmaFile, SigmaItem, SigmaResult } from '../../api/intake';
import type { RuleTestResult } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge } from '../../components/badges';
import { TimeRangeSelect } from '../../components/filters';
import { CodeBlock } from '../../components/JsonView';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Checkbox, cx, Disclosure, Field, InlineError, Page, PageHeader, Panel, Textarea } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { t, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';

/** What the server takes in one request. */
const MAX_FILES = 500;
const SIGMA_FILE = /\.ya?ml$/i;

const nameOf = (i: SigmaItem) => i.title || i.file || t('Rule without a title');

/** "rules/a.yml, line 12", for a rule or for one of its problems. */
function place(i: SigmaItem, line?: number | null): string {
  const n = line ?? i.line;
  return i.file ? t('{file}, line {line}', { file: i.file, line: n }) : t('line {line}', { line: n });
}

/** The refused rules under each reason, the most frequent reason first. A rule can have several. */
export function byReason(items: readonly SigmaItem[]): [string, { item: SigmaItem; line: number | null }[]][] {
  const reasons = new Map<string, { item: SigmaItem; line: number | null }[]>();
  for (const item of items) {
    if (item.status !== 'refused') continue;
    for (const p of item.problems) reasons.set(p.message, [...(reasons.get(p.message) ?? []), { item, line: p.line }]);
  }
  return [...reasons].sort((a, b) => b[1].length - a[1].length);
}

function Source({ onCheck, busy, error, onChange }: { onCheck: (files: SigmaFile[]) => void; busy: boolean; error: unknown; onChange: () => void }) {
  const [files, setFiles] = useState<SigmaFile[]>([]);
  const [ignored, setIgnored] = useState(0);
  const [text, setText] = useState('');
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const take = async (list: FileList | null) => {
    const all = [...(list ?? [])];
    const good = all.filter((f) => SIGMA_FILE.test(f.name));
    const read = await Promise.all(good.map(async (f) => ({ name: f.name, content: await f.text() })));
    setIgnored(all.length - good.length);
    setFiles((old) => [...old, ...read]);
    onChange();
  };
  const drop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    void take(e.dataTransfer.files);
  };
  const wanted = text.trim() ? [...files, { content: text }] : files;
  const tooMany = wanted.length > MAX_FILES;
  const refused = error instanceof ApiError ? error.fieldErrors().files : undefined;
  const failure = error instanceof ApiError && error.status === 413 ? t('These files are too large together. Import them in parts.') : refused ? tServer(refused) : error;

  return (
    <Panel title={t('1. Give ILIOS the rules')}>
      <div className="stack">
        <div className={cx('drop-area', over && 'over')} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop}>
          <FileUp size={22} aria-hidden />
          <span>{t('Drop Sigma files here (.yml)')}</span>
          <Button size="sm" onClick={() => input.current?.click()}>{t('Choose files')}</Button>
          <input ref={input} type="file" multiple hidden accept=".yml,.yaml" aria-label={t('Sigma files')} onChange={(e) => { void take(e.target.files); e.target.value = ''; }} />
        </div>
        {files.length ? (
          <div className="row small">
            <span>{tn(files.length, '{n} file chosen', '{n} files chosen')}</span>
            <Button size="sm" variant="ghost" onClick={() => { setFiles([]); setIgnored(0); onChange(); }}>{t('Remove')}</Button>
          </div>
        ) : null}
        {ignored ? <p className="small muted">{tn(ignored, '{n} other file was left out: only .yml and .yaml files are read, folders are not.', '{n} other files were left out: only .yml and .yaml files are read, folders are not.')}</p> : null}
        <Field label={t('Or paste a rule')} htmlFor="sigma-text">
          <Textarea id="sigma-text" mono rows={files.length ? 3 : 8} value={text} onChange={(e) => { setText(e.target.value); onChange(); }} />
        </Field>
        {tooMany ? <InlineError error={t('At most {n} files at once. Import them in parts.', { n: MAX_FILES })} /> : null}
        {failure ? <InlineError error={failure} /> : null}
        <div>
          <Button variant="primary" disabled={!wanted.length || tooMany} loading={busy} onClick={() => onCheck(wanted)}>{t('Check the rules')}</Button>
        </div>
      </div>
    </Panel>
  );
}

function ReadyRule({ item, checked, onChange, canWrite }: { item: SigmaItem; checked: boolean; onChange: (on: boolean) => void; canWrite: boolean }) {
  const name = nameOf(item);
  return (
    <li>
      <div className="row">
        {canWrite ? <Checkbox checked={checked} onChange={onChange} label={<strong>{name}</strong>} /> : <strong>{name}</strong>}
        {item.severity ? <SeverityBadge value={item.severity} /> : null}
        <span className="small muted break">{place(item)}</span>
      </div>
      {item.notes.length ? (
        <ul className="how-steps small">
          {item.notes.map((n) => <li key={n}>{tServer(n)}</li>)}
        </ul>
      ) : null}
      {item.yaml ? (
        <details className="small">
          <summary>{t('Show the converted rule')}</summary>
          <CodeBlock>{item.yaml}</CodeBlock>
        </details>
      ) : null}
    </li>
  );
}

function Preview({ result, canWrite, busy, onImport }: { result: SigmaResult; canWrite: boolean; busy: boolean; onImport: (ids: string[]) => void }) {
  const ready = result.items.filter((i) => i.status === 'ready');
  const reasons = byReason(result.items);
  const refused = result.items.filter((i) => i.status === 'refused').length;
  const known = result.items.filter((i) => i.status === 'exists' || i.status === 'duplicate');
  const [off, setOff] = useState<ReadonlySet<string>>(new Set());
  const ids = ready.flatMap((i) => (i.rule_id && !off.has(i.rule_id) ? [i.rule_id] : []));
  const set = (id: string, on: boolean) => {
    const next = new Set(off);
    if (on) next.delete(id);
    else next.add(id);
    setOff(next);
  };
  return (
    <Panel title={t('2. Look at the result')}>
      <div className="stack">
        <Summary tone={ready.length ? (refused ? 'warn' : 'ok') : 'bad'}>
          {tn(ready.length, '{n} rule can be imported.', '{n} rules can be imported.')}
          {refused ? ` ${tn(refused, '{n} rule cannot, the reasons are listed below.', '{n} rules cannot, the reasons are listed below.')}` : ''}
          {known.length ? ` ${tn(known.length, '{n} rule is here already or given twice.', '{n} rules are here already or given twice.')}` : ''}
        </Summary>
        {ready.length ? (
          <ul className="sigma-list" aria-label={t('Rules that can be imported')}>
            {ready.map((i) => (
              <ReadyRule key={i.rule_id} item={i} canWrite={canWrite} checked={!!i.rule_id && !off.has(i.rule_id)} onChange={(on) => i.rule_id && set(i.rule_id, on)} />
            ))}
          </ul>
        ) : null}
        {ready.length ? (
          canWrite ? (
            <div className="row">
              <Button variant="primary" icon={<Upload size={14} />} disabled={!ids.length} loading={busy} onClick={() => onImport(ids)}>
                {tn(ids.length, 'Import {n} rule as a draft', 'Import {n} rules as drafts')}
              </Button>
              <span className="small muted">{t('A draft is switched off: nothing happens until you switch it on.')}</span>
            </div>
          ) : (
            <p className="muted">{t('Somebody with the role operator or administrator can import them.')}</p>
          )
        ) : null}
        {known.length ? (
          <Disclosure title={t('Here already or given twice')} count={known.length}>
            <ul className="how-steps small">
              {known.map((i, n) => (
                <li key={n}>
                  {i.status === 'exists' && i.rule_id ? <Link to={`/rules/${encodeURIComponent(i.rule_id)}`}>{nameOf(i)}</Link> : nameOf(i)} <span className="muted">{place(i)}</span>
                </li>
              ))}
            </ul>
          </Disclosure>
        ) : null}
        {reasons.length ? (
          <section aria-label={t('Cannot be imported')}>
            <h3 className="section-title">{t('Cannot be imported')}</h3>
            <p className="small muted settings-prose">{t('ILIOS refuses a rule as a whole when one part of it has no counterpart here, because half a rule would miss attacks without anybody noticing.')}</p>
            <ul className="sigma-list">
              {reasons.map(([message, where]) => (
                <li key={message}>
                  <strong className="break">{tServer(message)}</strong>
                  <ul className="how-steps small">
                    {where.map((w, n) => (
                      <li key={n}>{nameOf(w.item)} <span className="muted">{place(w.item, w.line)}</span></li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    </Panel>
  );
}

/** What a test on past events means for the decision to switch a rule on. */
export function testText(r: Pick<RuleTestResult, 'events_scanned' | 'truncated' | 'detection_count'>): { tone: 'good' | 'warn' | 'neutral'; text: string } {
  const scanned = r.truncated
    ? t('Only the first {n} events were looked at.', { n: formatNumber(r.events_scanned) })
    : t('Events looked at: {n}.', { n: formatNumber(r.events_scanned) });
  if (r.events_scanned === 0) return { tone: 'neutral', text: t('There are no events in this time, so the test says nothing.') };
  if (r.detection_count === 0) return { tone: 'good', text: `${t('The rule would not have fired.')} ${scanned}` };
  return { tone: 'warn', text: `${tn(r.detection_count, 'The rule would have fired {n} time.', 'The rule would have fired {n} times.')} ${scanned}` };
}

function Draft({ item, range }: { item: SigmaItem; range: string }) {
  const toast = useToast();
  const id = item.rule_id ?? '';
  const test = useApiMutation(() => api.post<RuleTestResult>('/rules/test', { rule_id: id, range }));
  const enable = useApiMutation(() => api.post(`/rules/${encodeURIComponent(id)}/enable`), {
    invalidate: ['/rules', '/pipeline'],
    onError: (e) => toast.error(t('Could not change rule state'), errorMessage(e)),
  });
  const result = test.data ? testText(test.data) : null;
  return (
    <li>
      <div className="row">
        <Link to={`/rules/${encodeURIComponent(id)}`}><strong>{nameOf(item)}</strong></Link>
        {item.severity ? <SeverityBadge value={item.severity} /> : null}
        <Button size="sm" icon={<FlaskConical size={13} />} loading={test.isPending} onClick={() => test.mutate()}>
          {t('Test on past events')} <span className="sr-only">{nameOf(item)}</span>
        </Button>
        {enable.isSuccess ? (
          <Badge tone="good">{t('Switched on')}</Badge>
        ) : (
          <Button size="sm" loading={enable.isPending} onClick={() => enable.mutate()}>
            {t('Switch on')} <span className="sr-only">{nameOf(item)}</span>
          </Button>
        )}
      </div>
      {result ? <p className="small" role="status"><Badge tone={result.tone}>{t('Test')}</Badge> {result.text}</p> : null}
      {test.error ? <InlineError error={test.error} /> : null}
    </li>
  );
}

function Drafts({ result, onAgain }: { result: SigmaResult; onAgain: () => void }) {
  const [range, setRange] = useState('24h');
  const drafts = result.items.filter((i) => i.status === 'imported');
  const existing = result.items.filter((i) => i.status === 'exists').length;
  return (
    <Panel title={t('3. Test the drafts and switch them on')}>
      <div className="stack">
        <Summary tone={drafts.length ? 'ok' : 'neutral'}>
          {tn(drafts.length, '{n} rule was imported and is switched off.', '{n} rules were imported and are switched off.')}
          {existing ? ` ${tn(existing, '{n} rule was here already and stayed as it is.', '{n} rules were here already and stayed as they are.')}` : ''}
        </Summary>
        {drafts.length ? (
          <>
            <p className="settings-prose">{t('Test each rule on the events ILIOS has stored. A rule that would have fired often on harmless events needs a change first; open it to edit it.')}</p>
            <div className="row">
              <span className="small">{t('Which events:')}</span> <TimeRangeSelect value={range} onChange={setRange} />
            </div>
            <ul className="sigma-list" aria-label={t('Imported drafts')}>
              {drafts.map((i) => <Draft key={i.rule_id} item={i} range={range} />)}
            </ul>
            <p className="small muted">
              <T text="You can also do this later: the drafts are among the <a>rules that are switched off</a>." tags={{ a: (c) => <Link to="/rules?source=custom&enabled=false">{c}</Link> }} />
            </p>
          </>
        ) : null}
        <div>
          <Button onClick={onAgain}>{t('Import more rules')}</Button>
        </div>
      </div>
    </Panel>
  );
}

export default function SigmaImportPage() {
  const { can } = useAuth();
  const [files, setFiles] = useState<SigmaFile[]>([]);
  const [round, setRound] = useState(0);
  const preview = useApiMutation((f: SigmaFile[]) => api.post<SigmaResult>('/rules/sigma/preview', { files: f }));
  const run = useApiMutation((ids: string[]) => api.post<SigmaResult>('/rules/sigma/import', { files, rule_ids: ids }), { invalidate: ['/rules', '/pipeline'] });
  const checked = useMemo(() => (run.data ? null : preview.data), [run.data, preview.data]);
  const again = () => {
    preview.reset();
    run.reset();
    setFiles([]);
    setRound((n) => n + 1);
  };
  return (
    <Page width="reading">
      <Link to="/rules" className="back-link">
        <ArrowLeft size={14} aria-hidden />{' '}{t('Detection Rules')}
      </Link>
      <PageHeader icon={<Upload size={20} />} title={t('Import Sigma rules')} subtitle={t('Sigma is a common format for detection rules. ILIOS converts such rules into its own.')} />
      <div className="stack">
        {run.data ? (
          <Drafts result={run.data} onAgain={again} />
        ) : (
          <>
            <Source
              key={round}
              busy={preview.isPending}
              error={preview.error}
              onChange={() => preview.reset()}
              onCheck={(f) => {
                setFiles(f);
                preview.mutate(f);
              }}
            />
            <p className="small muted settings-prose">
              {t('Mind the licence of the rules you import. Not every Sigma rule fits: counting, time windows and correlations cannot be converted, and many Windows rules only work on computers with Sysmon.')}
            </p>
            {checked ? <Preview key={preview.submittedAt} result={checked} canWrite={can('rules:write')} busy={run.isPending} onImport={(ids) => run.mutate(ids)} /> : null}
            {run.error ? <InlineError error={run.error} /> : null}
          </>
        )}
      </div>
    </Page>
  );
}
