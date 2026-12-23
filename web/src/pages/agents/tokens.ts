import type { EnrollmentToken } from '../../api/types';
import { t, tc } from '../../i18n';

export type TokenStateKey = 'active' | 'revoked' | 'expired' | 'used';

export function tokenState(token: EnrollmentToken, now: number = Date.now()): { key: TokenStateKey; label: string; tone: 'good' | 'muted' | 'bad' } {
  if (token.revoked_at) return { key: 'revoked', label: t('Revoked'), tone: 'bad' };
  if (Date.parse(token.expires_at) < now) return { key: 'expired', label: t('Expired'), tone: 'muted' };
  if (token.uses >= token.max_uses) return { key: 'used', label: t('Used up'), tone: 'muted' };
  return { key: 'active', label: tc('install code', 'Active'), tone: 'good' };
}

/** A token that can still connect a computer (and therefore can still be revoked). */
export function isUsableToken(token: EnrollmentToken, now: number = Date.now()): boolean {
  return tokenState(token, now).key === 'active';
}
