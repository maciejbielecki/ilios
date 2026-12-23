import { Component, type ReactNode } from 'react';
import { Link } from 'react-router';
import { t } from '../i18n';

/**
 * Keeps a failure of one page on that page: the menu stays usable. Give it the address as `key`, so that another page
 * starts afresh. A page that cannot be loaded after an update of the server ends here as well; reloading cures it.
 */
export class PageBoundary extends Component<{ children: ReactNode }, { error: unknown }> {
  override state: { error: unknown } = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error ?? new Error('unknown') };
  }

  override render() {
    const { error } = this.state;
    if (error === null) return this.props.children;
    return (
      <div className="state-panel" role="alert">
        <h1>{t('This page could not be shown')}</h1>
        <p className="state-text">{t('The console has a fault here, or the server was updated since you opened it. Reload the page first. If that does not help, report the message below to whoever runs ILIOS.')}</p>
        <p className="mono small" style={{ overflowWrap: 'anywhere' }}>{error instanceof Error ? error.message : String(error)}</p>
        <div className="row" style={{ justifyContent: 'center' }}>
          <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
            {t('Reload the page')}
          </button>
          <Link className="btn" to="/">
            {t('Go to Overview')}
          </Link>
        </div>
      </div>
    );
  }
}
