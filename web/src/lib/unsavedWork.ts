// A tiny registry of unsaved work, so that actions which leave the page without a router navigation
// (signing out clears the session first) can ask before discarding it. Editors register while they
// hold unsaved changes (see `useUnsavedGuard`); the sign-out handler calls `confirmSignOut()`.

import { t } from '../i18n';

export const SIGN_OUT_UNSAVED_PROMPT = t('You have unsaved changes. Sign out anyway?');

const sources = new Set<symbol>();
let releasedUntil = 0;

/** Mark unsaved work as present. Returns the function that withdraws the mark (call it when clean or unmounted). */
export function registerUnsavedWork(): () => void {
  const key = Symbol('unsaved-work');
  sources.add(key);
  return () => {
    sources.delete(key);
  };
}

export function hasUnsavedWork(): boolean {
  return sources.size > 0;
}

/** True right after the user agreed to discard (the navigation that follows must not ask a second time). */
export function unsavedWorkReleased(): boolean {
  return Date.now() < releasedUntil;
}

/**
 * Ask before signing out. Returns true when nothing is unsaved or the user agreed to discard it.
 * `ask` is injectable for tests; it defaults to `window.confirm`.
 */
export function confirmSignOut(ask: (message: string) => boolean = (m) => window.confirm(m)): boolean {
  if (!hasUnsavedWork()) return true;
  if (!ask(SIGN_OUT_UNSAVED_PROMPT)) return false;
  releasedUntil = Date.now() + 5_000;
  return true;
}
