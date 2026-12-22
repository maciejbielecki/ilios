// Settings → System status: does ILIOS itself work, what to do when a part does not, and who notices when all of it stops.

import { useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { SettingsResponse, SystemStatus } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { ToneGlyph } from '../../components/diagramShared';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Button, Field, Input, Panel } from '../../components/ui';
import { settingError } from '../settings/settingsText';
import { adviceFor, componentName, heartbeatState, levelOf, statusSentence, useSystemStatus } from './systemStatus';
import '../../styles/settings.css';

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
      toast.success('Saved');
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
              Save
            </Button>
          ) : null}
        </div>
      </Field>
    </form>
  );
}

function ComponentRows({ status }: { status: SystemStatus }) {
  const { can } = useAuth();
  return (
    <ul className="status-list" aria-label="Parts of ILIOS">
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
              <p>{c.detail}</p>
              {advice ? (
                <p className="status-advice">
                  <strong>What to do:</strong> {advice.text} {advice.link && can(advice.link.perm) ? <Link to={advice.link.to}>{advice.link.label}</Link> : null}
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
      return <Summary tone="off">No external monitor is set. If this server stops, nobody is told.</Summary>;
    case 'paused':
      return <Summary tone="bad">No sign of life is sent while a part of ILIOS has a problem, so that the monitor raises the alarm.</Summary>;
    case 'refused':
      return (
        <Summary tone="warn">
          The monitor did not accept the last sign of life (<Time value={h?.last_at} />): {h?.last_error}
        </Summary>
      );
    case 'waiting':
      return <Summary>The first sign of life is sent within a minute.</Summary>;
    default:
      return (
        <Summary tone="ok">
          The monitor accepted the last sign of life (<Time value={h?.last_at} />).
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
      {q.data && q.isError ? <div className="banner banner-warn" role="status">The server did not answer the last question about its state. This is what it said before.</div> : null}
      <QueryState query={q} skeletonRows={7}>
        {(s) => {
          const sentence = statusSentence(s);
          return (
            <>
              <Summary tone={sentence.tone}>{sentence.text}</Summary>
              <Panel title="Parts of ILIOS">
                {s.components.length ? <ComponentRows status={s} /> : null}
                <p className="small muted" style={{ marginBottom: 0 }}>
                  Version {s.version}. Running since <Time value={s.started_at} absolute />. {s.collected_at ? <>Checked <Time value={s.collected_at} />.</> : null}
                </p>
              </Panel>
              <Panel title="External monitor">
                <div className="stack">
                  <HeartbeatLine status={s} />
                  {url ? (
                    <SettingForm
                      id="hb-url"
                      settingKey={HEARTBEAT_KEY}
                      saved={textOf(url.value)}
                      canWrite={canWrite}
                      label="Address of the monitoring service"
                      placeholder="https://"
                      hint="A server that has stopped cannot report it itself. ILIOS calls this address every minute while it works, and the service at that address raises the alarm when the calls stop. The call carries no data. Leave the field empty to turn it off."
                      parse={(t) => ({ value: t.trim() })}
                    />
                  ) : null}
                </div>
              </Panel>
            </>
          );
        }}
      </QueryState>
      {minFree ? (
        <Panel title="Free disk space">
          <SettingForm
            id="min-free"
            settingKey={MIN_FREE_KEY}
            saved={textOf(minFree.value)}
            canWrite={canWrite}
            label="Warn when less is free than"
            unit="MB"
            hint="This is about the disk with the data directory of the server. 1024 MB is 1 GB. With 0 there is no warning."
            parse={(t) => (/^\d+$/.test(t.trim()) ? { value: Number(t.trim()) } : { error: 'Enter a whole number, for example 2048.' })}
          />
        </Panel>
      ) : null}
    </div>
  );
}
