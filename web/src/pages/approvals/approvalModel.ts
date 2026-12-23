// Plain-language sentences for the Approvals page, built from the fields of a remediation action
// (`action_type`, `params`, `agent_name`, `proposed_by_type`, `incident_ref`). Pure; the raw parameters stay
// available behind a disclosure.

import type { RemediationAction } from '../../api/types';
import { humanize } from '../../lib/format';
import { lowerWord } from '../incidents/labels';
import { waitingFor } from '../incidents/listModel';
import { t, tc, tid, tn } from '../../i18n';

type Params = Record<string, unknown>;
const text = (p: Params, k: string): string | null => (typeof p[k] === 'string' && p[k] ? (p[k] as string) : null);
const num = (p: Params, k: string): number | null => (typeof p[k] === 'number' ? (p[k] as number) : null);

/** Which way the traffic is blocked. */
const DIRECTION: Record<string, string> = { inbound: t('inbound'), outbound: t('outbound'), both: t('inbound and outbound') };

function indicatorPhrase(kind: string | null, value: string | null): string {
  const word = kind ? tid(`indicator.${kind}`, kind) : '';
  if (kind && value) return t('Add the {kind} indicator {value} to the threat list', { kind: word, value });
  if (kind) return t('Add the {kind} indicator to the threat list', { kind: word });
  return value ? t('Add an indicator {value} to the threat list', { value }) : t('Add an indicator to the threat list');
}

/** What the action does, as a verb phrase: "Terminate process powershell.exe (pid 4242)". */
export function actionPhrase(a: Pick<RemediationAction, 'action_type' | 'label' | 'params'>): string {
  const p = a.params ?? {};
  switch (a.action_type) {
    case 'kill_process': {
      const name = text(p, 'process_name');
      const pid = num(p, 'pid');
      const what = name ? t('Terminate process {name}', { name }) : t('Terminate process');
      return pid !== null ? `${what} (${t('pid {pid}', { pid })})` : what;
    }
    case 'block_ip': {
      const ip = text(p, 'ip');
      const dir = text(p, 'direction');
      const what = ip ? t('Block {ip}', { ip }) : t('Block an IP address');
      return dir ? `${what} (${DIRECTION[dir] ?? dir})` : what;
    }
    case 'disable_user_account': {
      const name = text(p, 'username');
      return name ? t('Disable user account {name}', { name }) : t('Disable user account');
    }
    case 'stop_service': {
      const name = text(p, 'service_name');
      return name ? t('Stop service {name}', { name }) : t('Stop service');
    }
    case 'quarantine_file': {
      const path = text(p, 'path');
      return path ? t('Quarantine file {path}', { path }) : t('Quarantine file');
    }
    case 'isolate_host':
      return t('Isolate the host from the network');
    case 'agent_isolate_host': {
      const hours = num(p, 'hours');
      return hours !== null ? tn(hours, 'Isolate the computer from the network for {n} hour', 'Isolate the computer from the network for {n} hours') : t('Isolate the computer from the network');
    }
    case 'agent_release_host':
      return t('End the isolation of the computer');
    case 'agent_stop_process': {
      const exe = text(p, 'exe');
      const pid = num(p, 'pid');
      const what = exe ? t('Stop process {name}', { name: exe }) : t('Stop a process');
      return pid !== null ? `${what} (${t('pid {pid}', { pid })})` : what;
    }
    case 'rotate_credentials': {
      const account = text(p, 'account');
      return account ? t('Rotate the credentials of {account}', { account }) : t('Rotate the credentials of an account');
    }
    case 'add_threat_indicator':
      return indicatorPhrase(text(p, 'kind'), text(p, 'value'));
    case 'disable_agent':
      return t('Disable the agent');
    case 'revoke_agent':
      return t('Revoke the agent’s enrolment');
    case 'mark_false_positive':
      return t('Mark the incident as a false positive');
    case 'create_suppression':
      return t('Suppress further detections of this kind');
    case 'collect_forensics':
      return t('Collect forensic data');
    default:
      return a.label ?? humanize(a.action_type);
  }
}

/** Who proposed it, as it stands after "proposed by". */
export function proposerPhrase(a: Pick<RemediationAction, 'proposed_by_type' | 'proposed_by_name'>): string {
  if (a.proposed_by_type === 'user') return a.proposed_by_name ? tc('proposed by', '{name}', { name: a.proposed_by_name }) : t('a user');
  if (a.proposed_by_type === 'ai') return t('the AI');
  if (a.proposed_by_type === 'rule') return t('a rule');
  return lowerWord(humanize(a.proposed_by_type));
}

/** "Terminate process powershell.exe (pid 4242) on DESKTOP-1, proposed by a rule for INC-000012" (no full stop). */
export function actionSentence(a: RemediationAction): string {
  const v = { action: actionPhrase(a), who: proposerPhrase(a) };
  const [computer, incident] = [a.agent_name, a.incident_ref];
  if (computer && incident) return t('{action} on {computer}, proposed by {who} for {incident}', { ...v, computer, incident });
  if (computer) return t('{action} on {computer}, proposed by {who}', { ...v, computer });
  if (incident) return t('{action}, proposed by {who} for {incident}', { ...v, incident });
  return t('{action}, proposed by {who}', v);
}

export interface ApprovalsSummary {
  tone: 'ok' | 'warn' | 'neutral';
  text: string;
  /** At least one waiting action is for THIS user to decide (the "You decide" step of the pipeline). */
  decide: boolean;
}

export interface ApprovalsSummaryInput {
  waiting: readonly Pick<RemediationAction, 'created_at' | 'proposed_by_type' | 'proposed_by'>[];
  tasks: readonly unknown[];
  userId?: string | null;
  /** The user holds remediation:approve. */
  canApprove: boolean;
  /** The user holds remediation:propose (may record outcomes). */
  canRecord?: boolean;
  /** Four-eyes rule: nobody approves their own proposal. */
  distinctApprover: boolean;
  now?: number;
}

/**
 * What waits for THIS user and what waits for someone else, in one or two sentences. Under the four-eyes rule
 * a proposal the user made themselves cannot be approved by them, so it is not "waiting for you".
 */
export function approvalsSummary({ waiting, tasks, userId, canApprove, canRecord = true, distinctApprover, now = Date.now() }: ApprovalsSummaryInput): ApprovalsSummary {
  const own = (a: (typeof waiting)[number]) => !!userId && a.proposed_by_type === 'user' && a.proposed_by === userId;
  const mine = canApprove ? waiting.filter((a) => !(distinctApprover && own(a))) : [];
  const blockedOwn = canApprove ? waiting.filter((a) => distinctApprover && own(a)) : [];
  const noRight = canApprove ? [] : waiting;
  const parts: string[] = [];
  if (mine.length) {
    const oldest = mine.reduce((a, b) => (Date.parse(b.created_at) < Date.parse(a.created_at) ? b : a));
    parts.push(
      tn(mine.length, '{n} action waits for your decision; the oldest for {time}.', '{n} actions wait for your decision; the oldest for {time}.', { time: waitingFor(oldest.created_at, now) }),
    );
  }
  if (blockedOwn.length) {
    parts.push(tn(blockedOwn.length, '{n} action you proposed waits for another administrator.', '{n} actions you proposed wait for another administrator.'));
  }
  if (noRight.length) {
    parts.push(tn(noRight.length, '{n} action waits for an approver; your role cannot approve them.', '{n} actions wait for an approver; your role cannot approve them.'));
  }
  if (tasks.length && canRecord) {
    parts.push(tn(tasks.length, '{n} approved manual task needs its outcome recorded once it is done.', '{n} approved manual tasks need their outcome recorded once they are done.'));
  }
  if (!parts.length) return { tone: 'ok', decide: false, text: waiting.length || tasks.length ? t('Nothing is waiting for you.') : t('Nothing needs your attention right now.') };
  return { decide: mine.length > 0, tone: mine.length || (tasks.length && canRecord) ? 'warn' : 'neutral', text: parts.join(' ') };
}
