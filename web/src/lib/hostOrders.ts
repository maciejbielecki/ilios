// The orders to agents in words: what became of one, and why.

import type { HostIsolation, ResponseOrder } from '../api/hostActions';
import type { RemediationAction } from '../api/types';
import { t, tc, tServer } from '../i18n';
import { formatShortDateTime, humanize } from './format';

const KIND_WORD: Record<string, string> = {
  isolate_host: t('isolate the computer'),
  release_host: t('end the isolation'),
  stop_process: t('stop a process'),
};

/** What an order is about, inside a sentence. */
export function orderKind(kind: string): string {
  return KIND_WORD[kind] ?? humanize(kind);
}

type Tone = 'good' | 'bad' | 'warn' | 'info' | 'muted';

const WORD: Record<string, [string, Tone]> = {
  waiting: [tc('order', 'Waiting for the computer'), 'info'],
  running: [t('Being carried out'), 'info'],
  executed: [t('Carried out'), 'good'],
  refused: [t('Refused by the computer'), 'bad'],
  failed: [t('Did not work'), 'bad'],
  expired: [t('No answer'), 'warn'],
};

export function orderWord(o: Pick<ResponseOrder, 'state'>): string {
  return WORD[o.state]?.[0] ?? humanize(o.state);
}

export function orderTone(o: Pick<ResponseOrder, 'state'>): Tone {
  return WORD[o.state]?.[1] ?? 'muted';
}

/** What became of an order, in sentences: the state, the reason the computer gave, and the end of an isolation. */
export function orderSentences(o: ResponseOrder): string[] {
  const detail = o.detail ? tServer(o.detail) : null;
  const until = formatShortDateTime(o.expires_at);
  const out: string[] = [];
  switch (o.state) {
    case 'waiting':
      out.push(t('Approved. The computer gets the order with its next report; it expires at {time} if there is no answer.', { time: until }));
      break;
    case 'running':
      out.push(t('The computer received the order and has not reported the result yet.'));
      break;
    case 'executed':
      out.push(detail ? t('Carried out: {detail}.', { detail }) : t('The computer carried it out.'));
      break;
    case 'refused':
      out.push(detail ? t('The computer refused and changed nothing: {detail}.', { detail }) : t('The computer refused and changed nothing.'));
      break;
    case 'failed':
      out.push(detail ? t('It did not work: {detail}.', { detail }) : t('It did not work.'));
      break;
    case 'expired':
      out.push(detail ? t('Expired without an answer in time: {detail}.', { detail }) : t('Expired without an answer in time.'));
      break;
    default:
      if (detail) out.push(detail);
  }
  if (o.released_at) {
    const time = formatShortDateTime(o.released_at);
    out.push(o.released_reason ? t('The isolation ended at {time}: {reason}.', { time, reason: tServer(o.released_reason) }) : t('The isolation ended at {time}.', { time }));
  }
  return out;
}

/** An isolation whose time is not over. */
export function isIsolated(i: HostIsolation | null | undefined, now = Date.now()): i is HostIsolation {
  return !!i && Date.parse(i.until) > now;
}

/** "DESKTOP-1", or words for a computer without a name. */
export function computerOf(r: Pick<RemediationAction, 'agent_name'>): string {
  return r.agent_name || t('this computer');
}
