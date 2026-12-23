// Proposing a host action (`POST /agents/{id}/response`): the dialogs of the computer page and of an event.
// They only propose; another person approves on the Approvals page.

import { useId, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { OctagonX } from 'lucide-react';
import { api, plainMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import { HOST_RESPONSE, useHostResponse, type HostActionState, type HostActionType, type HostResponse } from '../../api/hostActions';
import type { EventRow, IliosEvent, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { useToast } from '../../components/Toasts';
import { Button, Field, InlineError, Input, KeyValue, Modal, Mono, Textarea } from '../../components/ui';
import { useRemediationSettings } from '../incidents/remediationSettings';
import { endSentence, sentenceCase } from '../modules/englishReason';
import { t, tServer } from '../../i18n';
import { T } from '../../i18n/T';

/** Why an action is not possible now, in words; null when it is possible. */
export function obstacle(resp: HostResponse, type: HostActionType): string | null {
  const a = resp.actions.find((x) => x.action_type === type);
  return a && !a.possible ? obstacleText(a) : null;
}

export function obstacleText(a: HostActionState): string {
  if (a.code === 'host_action_not_allowed') return t('This computer does not allow this action.');
  return plainMessage(a.code) ?? endSentence(sentenceCase(tServer(a.reason ?? '')));
}

/** Says after a proposal that nothing has happened yet, who decides and where. */
export function useProposedNotice(): (r: RemediationAction) => void {
  const toast = useToast();
  const settings = useRemediationSettings();
  return (r) => {
    if (r.status === 'blocked_by_policy') {
      toast.error(t('Proposal blocked by policy'), r.policy_decision.reason && tServer(r.policy_decision.reason));
      return;
    }
    const alone = settings.data?.require_distinct_approver === false;
    toast.push(
      {
        tone: 'success',
        title: t('Proposed, nothing has happened yet'),
        body: alone ? t('An administrator has to approve it on the page Approvals.') : t('Another person, an administrator, has to approve it on the page Approvals.'),
        href: '/approvals',
      },
      15_000,
    );
  };
}

/** The sentence about the approval at the end of each dialog. */
function ApprovalNote() {
  const settings = useRemediationSettings();
  const link = (c: ReactNode) => <Link to="/approvals">{c}</Link>;
  return (
    <p className="small muted" style={{ margin: 0 }}>
      {settings.data?.require_distinct_approver === false ? (
        <T text="This is only a proposal. It is carried out when an administrator approves it under <a>Approvals</a>." tags={{ a: link }} />
      ) : (
        <T text="This is only a proposal. It is carried out when another person, an administrator, approves it under <a>Approvals</a>." tags={{ a: link }} />
      )}
    </p>
  );
}

function ProposeDialog({
  agentId,
  type,
  title,
  params,
  ready = true,
  children,
  onClose,
}: {
  agentId: string;
  type: HostActionType;
  title: string;
  params: Record<string, unknown>;
  ready?: boolean;
  children: ReactNode;
  onClose: () => void;
}) {
  const id = useId();
  const [reason, setReason] = useState('');
  const proposed = useProposedNotice();
  const m = useApiMutation(() => api.post<RemediationAction>(`/agents/${agentId}/response`, { action_type: type, params, rationale: reason.trim() }), {
    invalidate: ['/remediations', HOST_RESPONSE],
    onSuccess: (r) => {
      proposed(r);
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!ready || !reason.trim()} onClick={() => m.mutate()}>
            {t('Propose')}
          </Button>
        </>
      }
    >
      <div className="stack">
        {children}
        <Field label={t('Reason')} htmlFor={id} required hint={t('The person who approves reads it.')}>
          <Textarea id={id} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <ApprovalNote />
        {m.error ? <InlineError error={m.error} /> : null}
      </div>
    </Modal>
  );
}

const DEFAULT_HOURS = '4';

export function IsolateDialog({ agentId, computer, isolated, onClose }: { agentId: string; computer: string; /** It is isolated already: the new time replaces the old one. */ isolated?: boolean; onClose: () => void }) {
  const id = useId();
  const [text, setText] = useState(DEFAULT_HOURS);
  const hours = Number(text);
  const valid = /^\d+$/.test(text.trim()) && hours >= 1 && hours <= 72;
  return (
    <ProposeDialog
      agentId={agentId}
      type="agent_isolate_host"
      title={isolated ? t('Isolate {computer} for longer', { computer }) : t('Isolate {computer}', { computer })}
      params={{ hours }}
      ready={valid}
      onClose={onClose}
    >
      <ul className="host-facts">
        <li>{t('The computer is cut off from the network. Only the ILIOS server, DNS and DHCP stay reachable, so ILIOS keeps watching it.')}</li>
        <li>{t('Remote desktop, SSH and file shares stop working at once, also for the people connected right now.')}</li>
        <li>
          <T text="It ends by itself after the time below. You can end it earlier on this page, or on the computer with {command} as administrator." values={{ command: <span className="mono">ilios-agent response release</span> }} />
        </li>
        <li>{t('Try it first on a computer that you can reach at its own keyboard.')}</li>
      </ul>
      <Field
        label={t('How long, in hours')}
        htmlFor={id}
        required
        hint={isolated ? t('From 1 to 72. The time counts from the moment the computer carries it out and replaces the present one.') : t('From 1 to 72. The time counts from the moment the computer carries it out.')}
        error={valid ? undefined : t('Enter a whole number from 1 to 72.')}
      >
        <Input id={id} type="number" min={1} max={72} step={1} value={text} onChange={(e) => setText(e.target.value)} style={{ maxWidth: 120 }} />
      </Field>
    </ProposeDialog>
  );
}

export function ReleaseDialog({ agentId, computer, onClose }: { agentId: string; computer: string; onClose: () => void }) {
  return (
    <ProposeDialog agentId={agentId} type="agent_release_host" title={t('End the isolation of {computer}', { computer })} params={{}} onClose={onClose}>
      <p style={{ margin: 0 }}>{t('The computer gets its network back before the time is over. Make sure that the danger is gone.')}</p>
      <p className="small muted" style={{ margin: 0 }}>
        <T text="When it is urgent: {command}, run as administrator on the computer, ends it at once and without an approval." values={{ command: <span className="mono">ilios-agent response release</span> }} />
      </p>
    </ProposeDialog>
  );
}

/** What names a process for certain, and does not say that it has ended: only such a process can be stopped. */
export function stoppable(ev: IliosEvent, row?: EventRow | null): boolean {
  const p = ev.process;
  return !!ev.agent_id && ev.action !== 'process_stop' && row?.agent_kind !== 'device' && typeof p?.pid === 'number' && !!p.start_time && !!p.exe;
}

/** "Stop this process" beside an event, for people who may propose. The event has to be a stored one. */
export function StopProcessButton({ ev, row }: { ev: IliosEvent; row?: EventRow | null }) {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  if (!can('remediation:propose') || !stoppable(ev, row)) return null;
  return (
    <>
      <Button size="sm" icon={<OctagonX size={13} aria-hidden />} onClick={() => setOpen(true)}>
        {t('Stop this process')}
      </Button>
      {open ? <StopProcessDialog ev={ev} computer={row?.agent_name || ev.host || ''} onClose={() => setOpen(false)} /> : null}
    </>
  );
}

function StopProcessDialog({ ev, computer, onClose }: { ev: IliosEvent; computer: string; onClose: () => void }) {
  const { can } = useAuth();
  const agentId = ev.agent_id as string;
  const q = useHostResponse(can('remediation:read') ? agentId : null);
  const why = q.data ? obstacle(q.data, 'agent_stop_process') : null;
  const p = ev.process!;
  return (
    <ProposeDialog agentId={agentId} type="agent_stop_process" title={t('Stop this process')} params={{ event_id: ev.id }} ready={!why && !q.isPending} onClose={onClose}>
      {why ? (
        <div className="banner banner-warn" role="note" style={{ margin: 0 }}>
          <T text="This is not possible now: {reason} <a>What is missing on this computer</a>" values={{ reason: why }} tags={{ a: (c) => <Link to={`/agents/${agentId}`}>{c}</Link> }} />
        </div>
      ) : null}
      <KeyValue
        items={[
          [t('Computer'), computer],
          [t('Program'), <Mono className="ev-wrap">{p.exe}</Mono>],
          ['PID', <Mono>{String(p.pid)}</Mono>],
          [t('Started'), <Time value={p.start_time} absolute />],
          ...(p.user ? ([[t('User'), p.user]] satisfies [string, ReactNode][]) : []),
        ]}
      />
      <p style={{ margin: 0 }}>
        {t('The agent ends exactly this process, and only if it is still running: same number, same start, same program. What was not saved in it is lost. Processes of the operating system and of ILIOS are refused.')}
      </p>
    </ProposeDialog>
  );
}
