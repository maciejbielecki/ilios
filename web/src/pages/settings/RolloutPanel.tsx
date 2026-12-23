// A build that goes out in stages: how far it is, why it stopped, and pause / continue / give up.

import { useState } from 'react';
import { Link } from 'react-router';
import { Pause, Play, X } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Rollout, StagedAgentUpdate } from '../../api/operations';
import { Lifecycle } from '../../components/Lifecycle';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton, Disclosure, InlineError, Modal, Panel } from '../../components/ui';
import { RolloutPlanFields } from './RolloutPlanFields';
import { memberCounts, memberWord, newPlan, planOf, rolloutSentence, rolloutSteps, stageName, troubled, waitsForHands } from './rolloutText';
import { t, tServer } from '../../i18n';
import { T } from '../../i18n/T';

const OS_NAME: Record<string, string> = { windows: 'Windows', linux: 'Linux' };

export function RolloutPanel({ build, canWrite }: { build: StagedAgentUpdate & { rollout: Rollout }; canWrite: boolean }) {
  const toast = useToast();
  const path = `/agent-updates/${build.id}/rollout`;
  const q = useApiQuery<Rollout>(path, undefined, { refetchInterval: 30_000 });
  // the list may already know a newer state than this panel's own last answer, and the other way round
  const r = q.data && q.data.updated_at >= build.rollout.updated_at ? q.data : build.rollout;
  const act = useApiMutation((verb: 'pause' | 'continue' | 'abort') => api.post<Rollout>(`${path}/${verb}`), {
    invalidate: ['/agent-updates'],
    onSuccess: (_r, verb) =>
      verb === 'pause' ? toast.success(t('Rollout paused')) : verb === 'continue' ? toast.success(t('Rollout continues')) : toast.success(t('Rollout given up')),
    onError: (e) => toast.error(t('The rollout could not be changed'), errorMessage(e)),
  });
  const s = rolloutSentence(r, build.version);
  const bad = troubled(q.data?.agents);
  const manual = (q.data?.agents ?? []).filter((a) => a.state === 'manual');
  const waiting = r.state === 'running' ? (r.waiting_for ?? []) : [];
  const stateOf = (id: string) => q.data?.agents?.find((a) => a.agent_id === id)?.state;
  const others = (q.data?.agents ?? []).filter((a) => !bad.includes(a) && !manual.includes(a));
  return (
    <Panel title={t('Rollout of version {version} for {os} ({package})', { version: build.version, os: OS_NAME[build.os] ?? build.os, package: build.package })}>
      <div className="stack">
        <Summary tone={s.tone}>{s.text}</Summary>
        <Lifecycle label={t('Stages')} steps={rolloutSteps(r)} />
        <dl className="update-counts">
          {memberCounts(r).map(([m, n]) => (
            <div key={m} data-testid={`rollout-${m}`}>
              <dt>{memberWord(m)}</dt>
              <dd>{n}</dd>
            </div>
          ))}
        </dl>
        {waiting.length > 0 ? (
          <div>
            <strong>{t('This stage waits for these computers')}</strong>
            <ul className="update-names" aria-label={t('This stage waits for these computers')}>
              {waiting.map((a) => {
                const state = stateOf(a.agent_id);
                return (
                  <li key={a.agent_id}>
                    <Link to={`/agents/${a.agent_id}`}>{a.name}</Link> <span className="small muted">{!a.online ? t('switched off') : state ? memberWord(state) : null}</span>
                  </li>
                );
              })}
            </ul>
            {waiting.length >= 50 ? <p className="small muted" style={{ margin: '4px 0 0' }}>{t('There may be more: the list ends after 50.')}</p> : null}
          </div>
        ) : null}
        {bad.length > 0 ? (
          <div>
            <strong>{t('Computers with a problem')}</strong>
            <ul className="update-names">
              {bad.map((a) => (
                <li key={a.agent_id}>
                  <Link to={`/agents/${a.agent_id}`}>{a.name}</Link> <span className="small">{a.detail ? tServer(a.detail) : memberWord(a.state)}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {r.state === 'stopped' ? (
          <div className="small prose-line">
            <p style={{ marginTop: 0 }}>{t('Look at these computers first. Then choose:')}</p>
            <ul className="update-names">
              <li>{t('The build is fine and the reason was something else: continue. The computers with a problem are offered it again.')}</li>
              <li>{t('The build is faulty: give up and publish a corrected build. A computer that went back to its old version does not install the same file again.')}</li>
            </ul>
          </div>
        ) : null}
        {manual.length > 0 ? (
          <div>
            <strong>{t('Computers where you install it by hand')}</strong>
            <p className="small prose-line" style={{ margin: '4px 0' }}>
              <T
                text="The configuration of these computers does not let the agent install updates. Install the package there yourself, or allow it with <span>allow_package_updates = true</span> and <span>enabled = true</span> in the <span>[update]</span> section of agent.toml. They do not count as failed."
                tags={{ span: (c) => <span className="mono">{c}</span> }}
              />
            </p>
            {waitsForHands(r, q.data?.agents) ? (
              <p className="small prose-line" style={{ margin: '4px 0' }}>
                <strong>{t('The rollout waits: this version has not worked on any computer yet. Install it on at least one of these.')}</strong>
              </p>
            ) : null}
            <ul className="update-names">
              {manual.map((a) => (
                <li key={a.agent_id}>
                  <Link to={`/agents/${a.agent_id}`}>{a.name}</Link>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {canWrite ? (
          <div className="row">
            {r.state === 'running' ? (
              <Button icon={<Pause size={14} />} loading={act.isPending} onClick={() => act.mutate('pause')}>
                {t('Pause')}
              </Button>
            ) : r.state === 'paused' ? (
              <Button variant="primary" icon={<Play size={14} />} loading={act.isPending} onClick={() => act.mutate('continue')}>
                {t('Continue')}
              </Button>
            ) : r.state === 'stopped' ? (
              <ConfirmButton
                icon={<Play size={14} />}
                title={t('Continue the rollout?')}
                message={t('Version {version} is offered to more computers again, also to those that had a problem with it. Only new problems stop it again.', { version: build.version })}
                confirmLabel={t('Continue')}
                onConfirm={() => act.mutateAsync('continue')}
              >
                {t('Continue')}
              </ConfirmButton>
            ) : null}
            <ConfirmButton
              variant="ghost"
              icon={<X size={14} />}
              title={t('Give up this rollout?')}
              message={t('No other computer gets version {version}. Computers that already have it keep it. You can start again later.', { version: build.version })}
              confirmLabel={t('Give up')}
              onConfirm={() => act.mutateAsync('abort')}
            >
              {t('Give up')}
            </ConfirmButton>
          </div>
        ) : null}
        {others.length > 0 ? (
          <Disclosure title={t('Computers in the stages so far')} count={others.length}>
            <ul className="update-names">
              {others.map((a) => (
                <li key={a.agent_id}>
                  <Link to={`/agents/${a.agent_id}`}>{a.name}</Link>{' '}
                  <span className="small muted">
                    {memberWord(a.state)} · {r.stages[a.stage] ? stageName(r.stages[a.stage]!) : ''}
                    {a.detail ? <> · {tServer(a.detail)}</> : null}
                  </span>
                </li>
              ))}
            </ul>
          </Disclosure>
        ) : null}
      </div>
    </Panel>
  );
}

/** Starts a rollout in stages for a build that is already there. */
export function StartRolloutDialog({ build, onClose }: { build: StagedAgentUpdate; onClose: () => void }) {
  const toast = useToast();
  const [f, setF] = useState(newPlan);
  const { plan, errors } = planOf(f);
  const start = useApiMutation(() => api.post<Rollout>(`/agent-updates/${build.id}/rollout`, plan), {
    invalidate: ['/agent-updates'],
    onSuccess: () => {
      toast.success(t('Rollout in stages started'));
      onClose();
    },
  });
  const refused = start.error?.fieldErrors() ?? {};
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('Offer version {version} in stages', { version: build.version })}
      description={t('From now on only the computers of the current stage are offered this build. Computers that already have it keep it.')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={start.isPending} disabled={Object.keys(errors).length > 0} onClick={() => start.mutate()}>
            {t('Start')}
          </Button>
        </>
      }
    >
      <RolloutPlanFields value={f} onChange={setF} os={build.os} arch={build.arch} errors={{ ...refused, ...errors }} />
      {start.error && Object.keys(refused).length === 0 ? <InlineError error={start.error} /> : null}
    </Modal>
  );
}
