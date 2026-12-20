// Plain-language sentences for the Approvals page, built from the fields of a remediation action
// (`action_type`, `params`, `agent_name`, `proposed_by_type`, `incident_ref`). Pure; the raw parameters stay
// available behind a disclosure.

import type { RemediationAction } from '../../api/types';
import { humanize } from '../../lib/format';
import { waitingFor } from '../incidents/listModel';

type Params = Record<string, unknown>;
const text = (p: Params, k: string): string | null => (typeof p[k] === 'string' && p[k] ? (p[k] as string) : null);
const num = (p: Params, k: string): number | null => (typeof p[k] === 'number' ? (p[k] as number) : null);

/** What the action does, as a verb phrase: "Terminate process powershell.exe (pid 4242)". */
export function actionPhrase(a: Pick<RemediationAction, 'action_type' | 'label' | 'params'>): string {
  const p = a.params ?? {};
  switch (a.action_type) {
    case 'kill_process': {
      const name = text(p, 'process_name');
      const pid = num(p, 'pid');
      return `Terminate process${name ? ` ${name}` : ''}${pid !== null ? ` (pid ${pid})` : ''}`;
    }
    case 'block_ip': {
      const ip = text(p, 'ip');
      const dir = text(p, 'direction');
      return `Block ${ip ?? 'an IP address'}${dir ? ` (${dir === 'both' ? 'inbound and outbound' : dir})` : ''}`;
    }
    case 'disable_user_account':
      return `Disable user account${text(p, 'username') ? ` ${text(p, 'username')}` : ''}`;
    case 'stop_service':
      return `Stop service${text(p, 'service_name') ? ` ${text(p, 'service_name')}` : ''}`;
    case 'quarantine_file':
      return `Quarantine file${text(p, 'path') ? ` ${text(p, 'path')}` : ''}`;
    case 'isolate_host':
      return 'Isolate the host from the network';
    case 'rotate_credentials':
      return `Rotate the credentials of${text(p, 'account') ? ` ${text(p, 'account')}` : ' an account'}`;
    case 'add_threat_indicator':
      return `Add ${text(p, 'kind') ? `the ${text(p, 'kind')} ` : 'an '}indicator${text(p, 'value') ? ` ${text(p, 'value')}` : ''} to the threat list`;
    case 'disable_agent':
      return 'Disable the agent';
    case 'revoke_agent':
      return 'Revoke the agent’s enrolment';
    case 'mark_false_positive':
      return 'Mark the incident as a false positive';
    case 'create_suppression':
      return 'Suppress further detections of this kind';
    case 'collect_forensics':
      return 'Collect forensic data';
    default:
      return a.label ?? humanize(a.action_type);
  }
}

export function proposerPhrase(a: Pick<RemediationAction, 'proposed_by_type' | 'proposed_by_name'>): string {
  if (a.proposed_by_type === 'user') return a.proposed_by_name ?? 'a user';
  if (a.proposed_by_type === 'ai') return 'the AI';
  if (a.proposed_by_type === 'rule') return 'a rule';
  return humanize(a.proposed_by_type).toLowerCase();
}

/** "Terminate process powershell.exe (pid 4242) on DESKTOP-1, proposed by a rule for INC-000012." */
export function actionSentence(a: RemediationAction): string {
  const where = a.agent_name ? ` on ${a.agent_name}` : '';
  const forInc = a.incident_ref ? ` for ${a.incident_ref}` : '';
  return `${actionPhrase(a)}${where}, proposed by ${proposerPhrase(a)}${forInc}`;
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

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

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
    parts.push(`${mine.length} ${plural(mine.length, 'action waits', 'actions wait')} for your decision; the oldest for ${waitingFor(oldest.created_at, now)}.`);
  }
  if (blockedOwn.length) {
    parts.push(`${blockedOwn.length} ${plural(blockedOwn.length, 'action you proposed waits', 'actions you proposed wait')} for another administrator.`);
  }
  if (noRight.length) {
    parts.push(`${noRight.length} ${plural(noRight.length, 'action waits', 'actions wait')} for an approver; your role cannot approve them.`);
  }
  if (tasks.length && canRecord) {
    parts.push(`${tasks.length} approved manual ${plural(tasks.length, 'task needs its outcome', 'tasks need their outcome')} recorded once ${plural(tasks.length, 'it is', 'they are')} done.`);
  }
  if (!parts.length) return { tone: 'ok', decide: false, text: waiting.length || tasks.length ? 'Nothing is waiting for you.' : 'Nothing needs your attention right now.' };
  return { decide: mine.length > 0, tone: mine.length || (tasks.length && canRecord) ? 'warn' : 'neutral', text: parts.join(' ') };
}
