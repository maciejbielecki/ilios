import { Code2 } from 'lucide-react';
import { t } from '../i18n';
import { T } from '../i18n/T';

/**
 * Link to the source code of this build.
 *
 * ILIOS is licensed under AGPL-3.0-or-later, which requires a modified
 * version run as a network service to offer its source to its users. The
 * address comes from `homepage` in `web/package.json`: whoever publishes a
 * modified build changes it there (see docs/development/DEVELOPMENT.md).
 */
export function SourceLink({ variant }: { variant: 'sidebar' | 'auth' }) {
  const url = __ILIOS_SOURCE_URL__;
  if (!url) return null;
  const title = t('ILIOS {version}, licensed under AGPL-3.0-or-later. Source code: {url}', { version: __ILIOS_VERSION__, url });
  if (variant === 'sidebar') {
    return (
      <a className="sidebar-source" href={url} target="_blank" rel="noreferrer noopener" title={title} aria-label={t('Source code (AGPL-3.0-or-later)')}>
        <Code2 size={16} />
        <span className="nav-label">{t('Source code')}</span>
      </a>
    );
  }
  return (
    <footer className="auth-foot">
      <T text="ILIOS {version} · AGPL-3.0-or-later · <a>Source code</a>" values={{ version: __ILIOS_VERSION__ }} tags={{ a: (c) => <a href={url} target="_blank" rel="noreferrer noopener">{c}</a> }} />
    </footer>
  );
}
