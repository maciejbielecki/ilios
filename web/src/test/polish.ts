import { startLanguage } from '../i18n';

/**
 * Opens the rest of a test file in Polish. The texts of a page are read when its module is loaded, so
 * import the page (and the harness) after this call, not at the top of the file:
 *
 *   await inPolish();
 *   const { renderPage } = await import('../test/harness');
 */
export async function inPolish(): Promise<void> {
  await startLanguage('pl');
}
