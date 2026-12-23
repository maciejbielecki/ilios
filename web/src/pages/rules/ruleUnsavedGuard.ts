// Protects unsaved editor work. The app runs on a data router (see main.tsx), so react-router's
// own `useBlocker` does the work: it intercepts link clicks, programmatic navigations from any
// component, and Back / Forward (a POP is undone by the router itself, restoring the history
// position, when the user stays). `beforeunload` covers closing / reloading the tab and leaving
// the site.

import { useCallback, useEffect, useRef } from 'react';
import { useBlocker } from 'react-router';
import { registerUnsavedWork, unsavedWorkReleased } from '../../lib/unsavedWork';
import { t } from '../../i18n';

export const UNSAVED_PROMPT = t('You have unsaved changes to this rule. Leave this page and discard them?');

/**
 * Block navigation away from the current page while `active`. Returns `allowNext()`: call it
 * right before a navigation the editor makes itself (after saving or deleting) so that it is not
 * blocked even though the dirty flag has not been re-rendered yet.
 */
export function useUnsavedGuard(active: boolean, message: string = UNSAVED_PROMPT): () => void {
  const activeRef = useRef(active);
  activeRef.current = active;
  const bypass = useRef(false);

  const blocker = useBlocker(
    useCallback(({ currentLocation, nextLocation }) => {
      if (bypass.current || unsavedWorkReleased()) return false;
      if (!activeRef.current) return false;
      return currentLocation.pathname !== nextLocation.pathname || currentLocation.search !== nextLocation.search;
    }, []),
  );

  useEffect(() => {
    if (blocker.state !== 'blocked') return;
    if (window.confirm(message)) blocker.proceed();
    else blocker.reset();
  }, [blocker, message]);

  // lets the sign-out button ask before it clears the session (see lib/unsavedWork.ts)
  useEffect(() => (active ? registerUnsavedWork() : undefined), [active]);

  useEffect(() => {
    if (!active) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (!activeRef.current) return;
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [active]);

  return useCallback(() => {
    bypass.current = true;
    // the flag only covers the navigation that follows right away
    setTimeout(() => {
      bypass.current = false;
    }, 0);
  }, []);
}
