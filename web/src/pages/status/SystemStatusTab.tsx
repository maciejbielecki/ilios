// Settings → System status: does ILIOS itself work, what to do when a part does not, and who notices when all of it stops.

import { useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { SettingsResponse, SystemStatus } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { ToneGlyph } from '../../components/diagramShared';
import { ErrorDetail } from '../../components/ErrorDetail';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Button, Field, Input, Panel } from '../../components/ui';
import { settingError } from '../settings/settingsText';
import { adviceFor, componentName, failingChannels, heartbeatState, levelOf, statusSentence, useSystemStatus, type FailingChannel } from './systemStatus';
import '../../styles/settings.css';
import { t, tServer } from '../../i18n';
import { T } from '../../i18n/T';

export const HEARTBEAT_KEY = 'monitoring.heartbeat_url';
export const MIN_FREE_KEY = 'monitoring.min_free_disk_mb';

/** One setting with its own Save button. `parse` returns the value to send, or what is wrong with the text. */
function SettingForm({
  id,
  settingKey,
  saved,
  canWrite,
  label,
  hint,
  unit,
  parse,
  placeholder,
}: {
  id: string;
  settingKey: string;
  saved: string;
  canWrite: boolean;
  label: string;
  hint: ReactNode;
  unit?: string;
  parse: (text: string) => { value: unknown } | { error: string };
  placeholder?: string;
}) {
  const toast = useToast();
  const [draft, setDraft] = useState<string | null>(null);
  const [wrong, setWrong] = useState<string | null>(null);
  const save = useApiMutation((value: unknown) => api.put(`/settings/${encodeURIComponent(settingKey)}`, { value }), {
    invalidate: ['/settings', '/system/status'],
    onSuccess: () => {
      setDraft(null);
      toast.success(t('Saved'));
    },
    onError: (e) => setWrong(settingError(e)),
  });
  const text = draft ?? saved;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const r = parse(text);
    if ('error' in r) return setWrong(r.error);
    setWrong(null);
    save.mutate(r.value);
  };
  return (
    <form onSubmit={submit} noValidate>
      <Field label={label} htmlFor={id} hint={hint} error={wrong}>
        <div className="settings-input-line">
          <Input
            id={id}
            value={text}
            readOnly={!canWrite}
            placeholder={placeholder}
            inputMode={unit ? 'numeric' : 'url'}
            onChange={(e) => {
              setDraft(e.target.value);
              setWrong(null);
            }}
          />
          {unit ? <span className="settings-unit">{unit}</span> : null}
          {canWrite ? (
            <Button type="submit" loading={save.isPending} disabled={text === saved}>
              {t('Save')}
            </Button>
          ) : null}
        </div>
      </Field>
    </form>
  );
}

function FailingChannels({ list }: { list: FailingChannel[] }) {
  const { can } = useAuth();
  if (!list.length) return null;
  return (
    <ul className="update-names" aria-label={t('Channels that do not deliver')}>
      {list.map((c) => (
        <li key={c.id}>
          {can('integrations:read') ? <Link to="/notifications?tab=channels">{c.name}</Link> : <strong>{c.name}</strong>}{' '}
          <span className="small muted">
            {c.since ? <T text="fails since {time}" values={{ time: <Time value={c.since} absolute /> }} /> : null}
            {c.last_failure_at ? <>{', '}<T text="last attempt {time}" values={{ time: <Time value={c.last_failure_at} /> }} /></> : null}
          </span>
          <ErrorDetail raw={c.error} tone="warn" compact />
        </li>
      ))}
    </ul>
  );
}

function ComponentRows({ status }: { status: SystemStatus }) {
  const { can } = useAuth();
  return (
    <ul className="status-list" aria-label={t('Parts of ILIOS')}>
      {status.components.map((c) => {
        const level = levelOf(c.state);
        const advice = adviceFor(c);
        return (
          <li key={c.id} className="status-row">
            <ToneGlyph tone={level.tone} size={14} />
            <div className="status-name">
              <strong>{componentName(c)}</strong>
              <span className="small muted">{level.word}</span>
            </div>
            <div className="status-text">
              <p>{tServer(c.detail)}</p>
              <FailingChannels list={failingChannels(c)} />
              {advice ? (
                <p className="status-advice">
                  <strong>{t('What to do:')}</strong> {advice.text} {advice.link && can(advice.link.perm) ? <Link to={advice.link.to}>{advice.link.label}</Link> : null}
                </p>
              ) : null}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function HeartbeatLine({ status }: { status: SystemStatus }) {
  const h = status.heartbeat;
  switch (heartbeatState(status)) {
    case 'off':
      return <Summary tone="off">{t('No external monitor is set. If this server stops, nobody is told.')}</Summary>;
    case 'paused':
      return <Summary tone="bad">{t('No sign of life is sent while a part of ILIOS has a problem, so that the monitor raises the alarm.')}</Summary>;
    case 'refused':
      return (
        <Summary tone="warn">
          <T text="The monitor did not accept the last sign of life ({time}):" values={{ time: <Time value={h?.last_at} /> }} />{' '}{tServer(h?.last_error ?? '')}
        </Summary>
      );
    case 'waiting':
      return <Summary>{t('The first sign of life is sent within a minute.')}</Summary>;
    default:
      return (
        <Summary tone="ok">
          <T text="The monitor accepted the last sign of life ({time})." values={{ time: <Time value={h?.last_at} /> }} />
        </Summary>
      );
  }
}

const textOf = (v: unknown) => (v === undefined || v === null ? '' : String(v));

export function SystemStatusTab() {
  const { can } = useAuth();
  const q = useSystemStatus();
  const settings = useApiQuery<SettingsResponse>(can('settings:read') ? '/settings' : null);
  const canWrite = can('settings:write');
  const url = settings.data?.[HEARTBEAT_KEY];
  const minFree = settings.data?.[MIN_FREE_KEY];
  return (
    <div className="stack">
      {q.data && q.isError ? <div className="banner banner-warn" role="status">{t('The server did not answer the last question about its state. This is what it said before.')}</div> : null}
      <QueryState query={q} skeletonRows={7}>
        {(s) => {
          const sentence = statusSentence(s);
          return (
            <>
              <Summary tone={sentence.tone}>{sentence.text}</Summary>
              <Panel title={t('Parts of ILIOS')}>
                {s.components.length ? <ComponentRows status={s} /> : null}
                <p className="small muted" style={{ marginBottom: 0 }}>
                  <T text="Version {version}. Running since {time}." values={{ version: s.version, time: <Time value={s.started_at} absolute /> }} />{' '}{s.collected_at ? <><T text="Checked {time}." values={{ time: <Time value={s.collected_at} /> }} /></> : null}
                </p>
              </Panel>
              <Panel title={t('External monitor')}>
                <div className="stack">
                  <HeartbeatLine status={s} />
                  {url ? (
                    <SettingForm
                      id="hb-url"
                      settingKey={HEARTBEAT_KEY}
                      saved={textOf(url.value)}
                      canWrite={canWrite}
                      label={t('Address of the monitoring service')}
                      placeholder="https://"
                      hint={t('A server that has stopped cannot report it itself. ILIOS calls this address every minute while it works, and the service at that address raises the alarm when the calls stop. The call carries no data. Leave the field empty to turn it off.')}
                      parse={(txt) => ({ value: txt.trim() })}
                    />
                  ) : null}
                </div>
              </Panel>
            </>
          );
        }}
      </QueryState>
      {minFree ? (
        <Panel title={t('Free disk space')}>
          <SettingForm
            id="min-free"
            settingKey={MIN_FREE_KEY}
            saved={textOf(minFree.value)}
            canWrite={canWrite}
            label={t('Warn when less is free than')}
            unit="MB"
            hint={t('This is about the disk with the data directory of the server. 1024 MB is 1 GB. With 0 there is no warning.')}
            parse={(txt) => (/^\d+$/.test(txt.trim()) ? { value: Number(txt.trim()) } : { error: t('Enter a whole number, for example 2048.') })}
          />
        </Panel>
      ) : null}
    </div>
  );
}
