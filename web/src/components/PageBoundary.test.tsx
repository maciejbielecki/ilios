import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { PageBoundary } from './PageBoundary';

describe('PageBoundary', () => {
  beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));
  afterEach(() => vi.restoreAllMocks());

  it('keeps the failure on the page and starts afresh with the next one', () => {
    const Broken = (): never => {
      throw new TypeError('no such field');
    };
    const page = (at: string, child: React.ReactNode) => (
      <MemoryRouter>
        <nav>menu</nav>
        <PageBoundary key={at}>{child}</PageBoundary>
      </MemoryRouter>
    );
    const { rerender } = render(page('/a', <Broken />));
    expect(screen.getByRole('alert')).toHaveTextContent('no such field');
    expect(screen.getByRole('button', { name: 'Reload the page' })).toBeInTheDocument();
    expect(screen.getByText('menu')).toBeInTheDocument();
    rerender(page('/b', <p>fine</p>));
    expect(screen.getByText('fine')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
