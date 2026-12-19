import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SourceLink } from './SourceLink';

describe('SourceLink', () => {
  it('links to the published source of this build in the sidebar', () => {
    render(<SourceLink variant="sidebar" />);
    const a = screen.getByRole('link', { name: /source code/i });
    expect(a).toHaveAttribute('href', __ILIOS_SOURCE_URL__);
    expect(__ILIOS_SOURCE_URL__).toMatch(/^https:\/\//);
    expect(a).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('names the version and licence on the sign-in screen', () => {
    render(<SourceLink variant="auth" />);
    expect(screen.getByText(new RegExp(`ILIOS ${__ILIOS_VERSION__.replace(/\./g, '\\.')}`))).toBeInTheDocument();
    expect(screen.getByText(/AGPL-3\.0-or-later/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Source code' })).toHaveAttribute('href', __ILIOS_SOURCE_URL__);
  });
});
