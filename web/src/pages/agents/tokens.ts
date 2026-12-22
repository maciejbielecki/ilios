import type { EnrollmentToken } from '../../api/types';

export type TokenStateKey = 'active' | 'revoked' | 'expired' | 'used';

export function tokenState(t: EnrollmentToken, now: number = Date.now()): { key: TokenStateKey; label: string; tone: 'good' | 'muted' | 'bad' } {
  if (t.revoked_at) return { key: 'revoked', label: 'Revoked', tone: 'bad' };
  if (Date.parse(t.expires_at) < now) return { key: 'expired', label: 'Expired', tone: 'muted' };
  if (t.uses >= t.max_uses) return { key: 'used', label: 'Used up', tone: 'muted' };
  return { key: 'active', label: 'Active', tone: 'good' };
}

/** A token that can still connect a computer (and therefore can still be revoked). */
export function isUsableToken(t: EnrollmentToken, now: number = Date.now()): boolean {
  return tokenState(t, now).key === 'active';
}
