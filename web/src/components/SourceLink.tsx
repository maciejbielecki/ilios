import { Code2 } from 'lucide-react';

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
  const title = `ILIOS ${__ILIOS_VERSION__}, licensed under AGPL-3.0-or-later. Source code: ${url}`;
  if (variant === 'sidebar') {
    return (
      <a className="sidebar-source" href={url} target="_blank" rel="noreferrer noopener" title={title} aria-label="Source code (AGPL-3.0-or-later)">
        <Code2 size={16} />
        <span className="nav-label">Source code</span>
      </a>
    );
  }
  return (
    <footer className="auth-foot">
      ILIOS {__ILIOS_VERSION__} · AGPL-3.0-or-later ·{' '}
      <a href={url} target="_blank" rel="noreferrer noopener">
        Source code
      </a>
    </footer>
  );
}
