// Rules, Vulnerabilities: the server fetches the lists of known vulnerabilities (OSV) by itself. The distributions of
// the enrolled computers are chosen beforehand; the state is shown for each one.

import { useState } from 'react';
import { Download, RefreshCw } from 'lucide-react';
import { api, ApiError, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { OsvEcosystem, OsvSync } from '../../api/intake';
import type { Agent } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { useAgents } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Checkbox, ConfirmButton, Disclosure, Field, InlineError, Input, Modal, Panel } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { t, tn, tServer } from '../../i18n';

/** How a distribution calls itself, and its name at OSV. openSUSE stands before SUSE, whose name it contains. */
const DISTRIBUTIONS: [RegExp, string][] = [
  [/debian/i, 'Debian'],
  [/ubuntu/i, 'Ubuntu'],
  [/alma/i, 'AlmaLinux'],
  [/rocky/i, 'Rocky Linux'],
  [/red ?hat/i, 'Red Hat'],
  [/opensuse/i, 'openSUSE'],
  [/suse|sles/i, 'SUSE'],
];

/** The ecosystems of the enrolled computers with the number of computers. */
export function ecosystemsOf(agents: readonly Pick<Agent, 'os_family' | 'os_name' | 'status'>[]): Map<string, number> {
  const found = new Map<string, number>();
  for (const a of agents) {
    if (a.os_family !== 'linux' || a.status === 'revoked') continue;
    const eco = DISTRIBUTIONS.find(([re]) => re.test(a.os_name ?? ''))?.[1];
    if (eco) found.set(eco, (found.get(eco) ?? 0) + 1);
  }
  return found;
}

function ResultBadge({ e }: { e: OsvEcosystem }) {
  switch (e.last_result) {
    case 'never':
      return <Badge tone="neutral">{t('First download')}</Badge>;
    case 'failed':
      return <Badge tone="warn">{t('Last download failed')}</Badge>;
    default:
      return <Badge tone="good">{t('Up to date')}</Badge>;
  }
}

function SyncForm({ sync, mine, onDone, submitLabel }: { sync: OsvSync; mine: Map<string, number>; onDone?: () => void; submitLabel: string }) {
  const toast = useToast();
  // nothing chosen by hand yet: what the computers run (the list of agents may arrive later than this form)
  const [picked, setPicked] = useState<string[] | null>(() => (sync.ecosystems.length ? sync.ecosystems.map((e) => e.ecosystem) : null));
  const chosen = picked ?? sync.available.map((a) => a.ecosystem).filter((e) => mine.has(e));
  const [hours, setHours] = useState(String(sync.interval_hours));
  const [url, setUrl] = useState(sync.base_url ?? '');
  const save = useApiMutation(
    () => api.put<OsvSync>('/vulnerabilities/sync', { enabled: true, ecosystems: chosen, interval_hours: Number(hours), base_url: url.trim() }),
    {
      invalidate: ['/vulnerabilities/sync'],
      onSuccess: () => {
        toast.success(t('Synchronisation is on'), t('The first download can take several minutes.'));
        onDone?.();
      },
    },
  );
  const fields = save.error instanceof ApiError ? save.error.fieldErrors() : {};
  const wrong = (f: string) => (fields[f] ? tServer(fields[f]) : null);
  const hoursOk = /^\d+$/.test(hours.trim());
  const box = (name: string) => (
    <Checkbox
      key={name}
      checked={chosen.includes(name)}
      onChange={(on) => setPicked(on ? [...chosen, name] : chosen.filter((x) => x !== name))}
      label={mine.has(name) ? `${name} (${tn(mine.get(name) ?? 0, '{n} of your computers', '{n} of your computers')})` : name}
    />
  );
  const useful = sync.available.filter((a) => a.in_inventory);
  const others = sync.available.filter((a) => !a.in_inventory);
  return (
    <div className="stack">
      <Field label={t('For which Linux distributions')} error={wrong('ecosystems')} hint={t('Choose only what you run: each one is a download of its own. There is no such list for Windows here.')}>
        <div className="check-grid">{useful.map((a) => box(a.ecosystem))}</div>
      </Field>
      <Summary>
        {t('The first download fetches the complete list and needs up to 2 GiB on the disk of the server for a while. After that only changes are fetched. Nothing about your computers is sent anywhere.')}
      </Summary>
      <Disclosure title={t('More settings')} id="osv-more" problem={!hoursOk || !url.trim() || !!fields.base_url || !!fields.interval_hours}>
        <div className="stack">
          <Field label={t('Download every (hours)')} htmlFor="osv-hours" error={hoursOk ? wrong('interval_hours') : t('Enter a number.')} hint={t('From 1 to 168.')}>
            <Input id="osv-hours" inputMode="numeric" value={hours} onChange={(e) => setHours(e.target.value)} />
          </Field>
          <Field label={t('Address of the source')} htmlFor="osv-url" error={url.trim() ? wrong('base_url') : t('Enter an address')} hint={t('Change it only when this server has no internet access and you keep a copy in your own network.')}>
            <Input id="osv-url" mono value={url} onChange={(e) => setUrl(e.target.value)} />
          </Field>
          <Field label={t('Other package lists')} hint={t('Agents do not report packages of these kinds, so nothing would be found for your computers.')}>
            <div className="check-grid">{others.map((a) => box(a.ecosystem))}</div>
          </Field>
        </div>
      </Disclosure>
      {save.error && Object.keys(fields).length === 0 ? <InlineError error={save.error} /> : null}
      <div className="row">
        <Button variant="primary" icon={<Download size={14} aria-hidden />} disabled={!chosen.length || !hoursOk || !url.trim()} loading={save.isPending} onClick={() => save.mutate()}>
          {submitLabel}
        </Button>
        {!chosen.length ? <span className="small muted">{t('Choose at least one distribution.')}</span> : null}
      </div>
    </div>
  );
}

function SyncState({ sync, canWrite, onChange }: { sync: OsvSync; canWrite: boolean; onChange: () => void }) {
  const toast = useToast();
  const failed = sync.ecosystems.filter((e) => e.last_result === 'failed').length;
  const waiting = sync.ecosystems.filter((e) => e.last_result === 'never').length;
  const run = useApiMutation(() => api.post('/vulnerabilities/sync/run', {}), {
    invalidate: ['/vulnerabilities/sync'],
    onSuccess: () => toast.success(t('Download started'), t('The result appears here in a moment.')),
    onError: (e) => toast.error(t('Could not start the download'), errorMessage(e)),
  });
  const off = useApiMutation(() => api.put<OsvSync>('/vulnerabilities/sync', { enabled: false }), {
    invalidate: ['/vulnerabilities/sync'],
    onSuccess: () => toast.success(t('Synchronisation is off')),
    onError: (e) => toast.error(t('Update failed'), errorMessage(e)),
  });
  return (
    <div className="stack">
      <Summary tone={failed ? 'warn' : waiting ? 'neutral' : 'ok'}>
        {failed
          ? tn(failed, '{n} list could not be updated. What is stored stays in use, and ILIOS tries again by itself.', '{n} lists could not be updated. What is stored stays in use, and ILIOS tries again by itself.')
          : waiting
            ? t('The first download is under way. It can take several minutes.')
            : t('ILIOS keeps the list of known vulnerabilities up to date by itself.')}
      </Summary>
      <DataTable<OsvEcosystem>
        rows={sync.ecosystems}
        rowKey={(e) => e.ecosystem}
        caption={t('Lists of known vulnerabilities')}
        columns={[
          {
            id: 'name',
            header: t('Distribution'),
            grow: true,
            cell: (e) => (
              <div style={{ minWidth: 0 }}>
                <strong>{e.ecosystem}</strong>
                {e.last_result === 'failed' ? <div className="small break" style={{ color: 'var(--warn)' }}>{tServer(e.last_error ?? '')}</div> : null}
              </div>
            ),
          },
          { id: 'state', header: t('State'), width: 170, cell: (e) => <ResultBadge e={e} /> },
          {
            id: 'counts',
            header: t('Last download'),
            hideBelow: 'lg',
            maxWidth: 320,
            cell: (e) =>
              e.last_counts?.stored === undefined ? (
                <span className="muted">—</span>
              ) : (
                <span className="small">
                  {t('stored: {stored}, withdrawn: {withdrawn}, skipped: {skipped}', { stored: formatNumber(e.last_counts.stored), withdrawn: formatNumber(e.last_counts.withdrawn ?? 0), skipped: formatNumber(e.last_counts.skipped ?? 0) })}
                </span>
              ),
          },
          { id: 'last', header: t('Last successful download'), width: 190, hideBelow: 'sm', cell: (e) => <Time value={e.last_success_at} /> },
          { id: 'next', header: t('Next download'), width: 150, hideBelow: 'md', cell: (e) => <Time value={e.next_run_at} /> },
        ]}
      />
      {canWrite ? (
        <div className="row">
          <Button icon={<RefreshCw size={14} />} loading={run.isPending} onClick={() => run.mutate()}>{t('Download now')}</Button>
          <Button onClick={onChange}>{t('Change')}</Button>
          <ConfirmButton
            title={t('Switch the synchronisation off?')}
            message={t('What is stored stays and is still compared, but new vulnerabilities are no longer noticed.')}
            confirmLabel={t('Switch off')}
            onConfirm={() => off.mutateAsync()}
          >
            {t('Switch off')}
          </ConfirmButton>
        </div>
      ) : null}
    </div>
  );
}

export function OsvSyncPanel() {
  const { can } = useAuth();
  const canWrite = can('rules:write');
  const { agents } = useAgents();
  const mine = ecosystemsOf(agents);
  const q = useApiQuery<OsvSync>('/vulnerabilities/sync', undefined, { refetchInterval: 15_000 });
  const [changing, setChanging] = useState(false);
  return (
    <Panel title={t('Known vulnerabilities, updated by itself')}>
      <QueryState query={q}>
        {(s) =>
          s.enabled ? (
            <>
              <SyncState sync={s} canWrite={canWrite} onChange={() => setChanging(true)} />
              {changing ? (
                <Modal open onOpenChange={setChanging} title={t('Change the synchronisation')}>
                  <SyncForm sync={s} mine={mine} onDone={() => setChanging(false)} submitLabel={t('Save')} />
                </Modal>
              ) : null}
            </>
          ) : (
            <div className="stack">
              <p className="settings-prose">
                {t('ILIOS can compare the programs on your Linux computers with public lists of known vulnerabilities (OSV) and show which ones need an update. This is off now.')}
              </p>
              {canWrite ? <SyncForm sync={s} mine={mine} submitLabel={t('Switch on')} /> : <p className="muted">{t('Somebody with the role operator or administrator can switch it on.')}</p>}
            </div>
          )
        }
      </QueryState>
    </Panel>
  );
}
