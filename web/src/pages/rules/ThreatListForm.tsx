// Add a public list of dangerous addresses, domains or file hashes, or change one. A new list is looked at before it
// can be added: the server downloads it once and says what it would take from it.

import { useState } from 'react';
import { ExternalLink } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ListKind, ListPreview, ListSuggestion, ThreatList } from '../../api/intake';
import { SEVERITIES, type Severity } from '../../api/types';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Button, Disclosure, Field, InlineError, Input, Modal, Select } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { SEVERITY_LABEL } from '../../lib/severity';
import { t, tc, tn, tServer } from '../../i18n';

const MARK = '{secret}';

export const LIST_KIND: Record<ListKind, string> = {
  ip: t('IP addresses and networks'),
  domain: t('Domains'),
  sha256: t('File hashes (SHA-256)'),
};

interface Draft {
  name: string;
  url: string;
  secret: string;
  kind: ListKind;
  format: 'text' | 'csv';
  csv_column: string;
  severity: Severity;
  description: string;
  interval_hours: string;
  keep_days: string;
  max_entries: string;
}

const EMPTY: Draft = { name: '', url: '', secret: '', kind: 'ip', format: 'text', csv_column: '1', severity: 'high', description: '', interval_hours: '24', keep_days: '14', max_entries: '200000' };

const fromSuggestion = (s: ListSuggestion): Draft => ({ ...EMPTY, name: s.name, url: s.url, kind: s.kind, format: s.format, csv_column: String(s.csv_column ?? 1), interval_hours: String(s.interval_hours) });

const fromList = (l: ThreatList): Draft => ({
  name: l.name,
  url: l.url ?? '',
  secret: '',
  kind: l.kind,
  format: l.format,
  csv_column: String(l.csv_column ?? 1),
  severity: l.severity,
  description: l.description,
  interval_hours: String(l.interval_hours),
  keep_days: String(l.keep_days),
  max_entries: String(l.max_entries),
});

export function Suggestions({ onPick, onOwn }: { onPick: (s: ListSuggestion) => void; onOwn: () => void }) {
  const q = useApiQuery<{ items: ListSuggestion[] }>('/threat-lists/suggestions');
  return (
    <QueryState query={q}>
      {(d) => (
        <ul className="choice-cards" aria-label={t('Suggested lists')}>
          {d.items.map((s) => (
            <li key={s.name}>
              <strong>{s.name}</strong>
              <span className="small muted">{LIST_KIND[s.kind]}</span>
              <p>{tServer(s.note)}</p>
              <p className="small">
                {t('Terms:')} {tServer(s.license)}{' '}
                <a href={s.terms_url} target="_blank" rel="noreferrer noopener">
                  {t('Read the terms')} <ExternalLink size={11} aria-hidden />
                </a>
              </p>
              <Button size="sm" onClick={() => onPick(s)}>
                {tc('threat list', 'Choose')} <span className="sr-only">{s.name}</span>
              </Button>
            </li>
          ))}
          <li>
            <strong>{t('Another list')}</strong>
            <p>{t('Any text or CSV file with one address, domain or SHA-256 hash per line, also from a server of your own.')}</p>
            <Button size="sm" onClick={onOwn}>{t('Enter an address')}</Button>
          </li>
        </ul>
      )}
    </QueryState>
  );
}

function PreviewResult({ p, tooLong }: { p: ListPreview; tooLong: boolean }) {
  if (!p.ok) return <Summary tone="bad">{t('This list cannot be used: {why}', { why: tServer(p.error) })}</Summary>;
  const left = p.invalid + p.excluded;
  return (
    <div className="stack-sm">
      {tooLong ? (
        <Summary tone="bad">{t('The list can be read, but it is longer than “Most entries” allows, so ILIOS would refuse it. Raise the number under “More settings”.')}</Summary>
      ) : (
      <Summary tone="ok">{tn(p.entries, 'The list works. ILIOS would take {n} entry from it.', 'The list works. ILIOS would take {n} entries from it.')}</Summary>
      )}
      {p.samples.length ? (
        <p className="small">
          {t('For example:')} <span className="mono break">{p.samples.slice(0, 5).map((s) => s.value).join(', ')}</span>
        </p>
      ) : null}
      {left ? (
        <Disclosure title={t('Left out')} count={left}>
          <ul className="how-steps small">
            {p.left_out.map((x, i) => (
              <li key={i}>
                <span className="mono">{x.value}</span>: {tServer(x.reason)}
              </li>
            ))}
          </ul>
          {left > p.left_out.length ? <p className="small muted">{t('These are examples; {n} lines are left out in all.', { n: formatNumber(left) })}</p> : null}
        </Disclosure>
      ) : null}
    </div>
  );
}

export function ThreatListForm({ list, onClose }: { list: ThreatList | null; onClose: () => void }) {
  const toast = useToast();
  const [chosen, setChosen] = useState<ListSuggestion | 'own' | null>(null);
  const [d, setD] = useState<Draft>(() => (list ? fromList(list) : EMPTY));
  const needsSecret = d.url.includes(MARK);
  const column = d.format === 'csv' ? Number(d.csv_column) : undefined;

  const check = useApiMutation(() => api.post<ListPreview>('/threat-lists/preview', { url: d.url.trim(), secret: needsSecret ? d.secret.trim() : undefined, kind: d.kind, format: d.format, csv_column: column }));
  const save = useApiMutation(
    () => {
      const body = {
        name: d.name.trim(),
        url: d.url.trim(),
        // a changed list keeps its secret unless a new one is typed or the address has no place for one
        secret: d.secret.trim() || (list?.has_secret && !needsSecret ? null : undefined),
        kind: d.kind,
        format: d.format,
        csv_column: column,
        severity: d.severity,
        description: d.description.trim(),
        interval_hours: Number(d.interval_hours),
        keep_days: Number(d.keep_days),
        max_entries: Number(d.max_entries),
      };
      return list ? api.patch<ThreatList>(`/threat-lists/${list.id}`, body) : api.post<ThreatList>('/threat-lists', { ...body, enabled: true });
    },
    {
      invalidate: ['/threat-lists', '/threat-indicators', '/pipeline'],
      onSuccess: () => {
        toast.success(list ? t('List saved') : t('List added'), list ? undefined : t('The first download has started.'));
        onClose();
      },
    },
  );

  /** A change of what is downloaded makes the check worthless. */
  const change = (x: Partial<Draft>, content = false) => {
    setD((old) => ({ ...old, ...x }));
    if (content) {
      check.reset();
      save.reset();
    }
  };
  // a check is only offered before saving, so its answer is the newer one
  const failed = check.error ?? save.error;
  const fields = failed instanceof ApiError ? failed.fieldErrors() : {};
  const wrong = (f: string) => (fields[f] ? tServer(fields[f]) : null);
  const isNumber = (v: string) => /^\d+$/.test(v.trim());
  const numberError = (v: string) => (isNumber(v) ? null : t('Enter a number.'));
  const more = ['interval_hours', 'keep_days', 'max_entries', 'description'].some((f) => fields[f]) || ![d.interval_hours, d.keep_days, d.max_entries].every(isNumber);
  const found = check.data?.ok ? check.data.entries : 0;
  const tooLong = isNumber(d.max_entries) && found > Number(d.max_entries);
  const numbers = [d.interval_hours, d.keep_days, d.max_entries].every(isNumber) && (d.format === 'text' || isNumber(d.csv_column));
  const secretMissing = needsSecret && !d.secret.trim() && !list?.has_secret;
  const ready = !!d.name.trim() && !!d.url.trim() && !secretMissing && numbers && !tooLong;
  const checked = !!list || (check.data?.ok ?? false);

  if (!list && !chosen)
    return (
      <Modal open wide onOpenChange={(o) => (o ? undefined : onClose())} title={t('Add a threat list')} description={t('Check that the terms of a list allow your use. Its publisher sees that this server downloads it.')}>
        <Suggestions
          onPick={(s) => {
            setD(fromSuggestion(s));
            setChosen(s);
          }}
          onOwn={() => setChosen('own')}
        />
      </Modal>
    );

  return (
    <Modal
      open
      onOpenChange={(o) => (o ? undefined : onClose())}
      title={list ? t('Edit {name}', { name: list.name }) : t('Add a threat list')}
      footer={
        <>
          {list ? <Button onClick={onClose}>{t('Cancel')}</Button> : <Button onClick={() => { setChosen(null); setD(EMPTY); check.reset(); save.reset(); }}>{t('Back')}</Button>}
          {checked ? (
            <Button variant="primary" disabled={!ready} loading={save.isPending} onClick={() => save.mutate()}>
              {list ? t('Save') : t('Add and switch on')}
            </Button>
          ) : (
            <Button variant="primary" disabled={!ready} loading={check.isPending} onClick={() => check.mutate()}>
              {t('Check the list')}
            </Button>
          )}
        </>
      }
    >
      <div className="stack">
        {chosen && chosen !== 'own' ? (
          <p className="small">
            {tServer(chosen.note)} {t('Terms:')} {tServer(chosen.license)}{' '}
            <a href={chosen.terms_url} target="_blank" rel="noreferrer noopener">{t('Read the terms')}</a>
          </p>
        ) : null}
        <Field label={t('Name')} htmlFor="tl-name" required error={wrong('name')}>
          <Input id="tl-name" value={d.name} maxLength={100} onChange={(e) => change({ name: e.target.value })} />
        </Field>
        <Field label={t('Address of the list')} htmlFor="tl-url" required error={wrong('url')} hint={t('If the publisher gave you a key, write {mark} at its place in the address and enter the key below. It is then stored encrypted.', { mark: MARK })}>
          <Input id="tl-url" mono value={d.url} onChange={(e) => change({ url: e.target.value }, true)} />
        </Field>
        {needsSecret ? (
          <Field label={t('Key of the publisher')} htmlFor="tl-secret" required={!list?.has_secret} error={wrong('secret')} hint={list?.has_secret ? t('Leave empty to keep the stored key.') : undefined}>
            <Input id="tl-secret" mono autoComplete="off" value={d.secret} onChange={(e) => change({ secret: e.target.value }, true)} />
          </Field>
        ) : null}
        <Field label={t('What the list contains')} htmlFor="tl-kind" error={wrong('kind')}>
          <Select id="tl-kind" value={d.kind} onChange={(e) => change({ kind: e.target.value as ListKind }, true)} options={(Object.keys(LIST_KIND) as ListKind[]).map((k) => ({ value: k, label: LIST_KIND[k] }))} />
        </Field>
        <Field label={t('Format')} htmlFor="tl-format" error={wrong('format')}>
          <Select
            id="tl-format"
            value={d.format}
            onChange={(e) => change({ format: e.target.value as Draft['format'] }, true)}
            options={[
              { value: 'text', label: t('Text, one entry per line') },
              { value: 'csv', label: t('Table (CSV)') },
            ]}
          />
        </Field>
        {d.format === 'csv' ? (
          <Field label={t('Column with the entries')} htmlFor="tl-column" error={numberError(d.csv_column) ?? wrong('csv_column')} hint={t('Counted from 1.')}>
            <Input id="tl-column" inputMode="numeric" value={d.csv_column} onChange={(e) => change({ csv_column: e.target.value }, true)} />
          </Field>
        ) : null}
        <Field label={t('Severity of a match')} htmlFor="tl-severity" error={wrong('severity')}>
          <Select id="tl-severity" value={d.severity} onChange={(e) => change({ severity: e.target.value as Severity })} options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))} />
        </Field>
        <Disclosure title={t('More settings')} id="list-more" problem={more || tooLong}>
          <div className="stack">
            <Field label={t('Download every (hours)')} htmlFor="tl-interval" error={numberError(d.interval_hours) ?? wrong('interval_hours')} hint={t('1 to 168. Most publishers ask for once a day at most.')}>
              <Input id="tl-interval" inputMode="numeric" value={d.interval_hours} onChange={(e) => change({ interval_hours: e.target.value })} />
            </Field>
            <Field label={t('Stop using the entries after (days)')} htmlFor="tl-keep" error={numberError(d.keep_days) ?? wrong('keep_days')} hint={t('When no download works for so long, the entries no longer count: old addresses belong to somebody else by then.')}>
              <Input id="tl-keep" inputMode="numeric" value={d.keep_days} onChange={(e) => change({ keep_days: e.target.value })} />
            </Field>
            <Field label={t('Most entries')} htmlFor="tl-max" error={numberError(d.max_entries) ?? (tooLong ? t('The list has {n} entries. Enter at least this number, or ILIOS refuses the list.', { n: formatNumber(found) }) : wrong('max_entries'))} hint={t('A longer list is refused as a whole. At most 500000.')}>
              <Input id="tl-max" inputMode="numeric" value={d.max_entries} onChange={(e) => change({ max_entries: e.target.value })} />
            </Field>
            <Field label={t('Description')} htmlFor="tl-description" error={wrong('description')}>
              <Input id="tl-description" value={d.description} onChange={(e) => change({ description: e.target.value })} />
            </Field>
          </div>
        </Disclosure>
        {check.data ? <PreviewResult p={check.data} tooLong={tooLong} /> : null}
        {failed && Object.keys(fields).length === 0 ? <InlineError error={failed} /> : null}
      </div>
    </Modal>
  );
}
