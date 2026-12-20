import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { DataTable, type Column } from './DataTable';
import { Summary } from './Summary';
import { Page } from './ui';
import { TriangleAlert as AlertTriangle } from 'lucide-react';

describe('Page', () => {
  it('full (default) is an uncapped wrapper', () => {
    const { container } = render(<Page>content</Page>);
    expect(container.firstElementChild).toHaveClass('page', 'page-full');
    expect(container.querySelector('.page-reading')).toBeNull();
  });

  it('reading is a main column, plus a labelled aside when given', () => {
    const { container } = render(
      <Page width="reading" aside={<p>about</p>} asideLabel="About this form">
        <p>form</p>
      </Page>,
    );
    expect(container.firstElementChild).toHaveClass('page-reading', 'has-aside');
    expect(container.querySelector('.page-main')).toHaveTextContent('form');
    const aside = screen.getByRole('complementary', { name: 'About this form' });
    expect(aside).toHaveClass('page-aside');
    // main first, aside after it: below the column on narrow screens, to its right from 1440 px
    expect(container.querySelector('.page-main')!.nextElementSibling).toBe(aside);
  });

  it('reading without an aside has no aside and no has-aside', () => {
    const { container } = render(<Page width="reading">form</Page>);
    expect(container.firstElementChild).not.toHaveClass('has-aside');
    expect(screen.queryByRole('complementary')).toBeNull();
  });

  it('full still renders an aside (below), never drops it', () => {
    render(<Page aside="extra">main</Page>);
    expect(screen.getByRole('complementary', { name: 'Related information' })).toHaveTextContent('extra');
  });
});

describe('Summary', () => {
  it('speaks its tone and shows the sentence and actions', () => {
    render(<Summary tone="warn" actions={<button type="button">Review</button>}><strong>3 incidents</strong> are waiting.</Summary>);
    expect(screen.getByText(/Needs attention:/)).toBeInTheDocument();
    expect(screen.getByText('3 incidents')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review' })).toBeInTheDocument();
  });

  it('neutral announces nothing extra and an icon can be given', () => {
    const { container } = render(<Summary icon={AlertTriangle}>Just text.</Summary>);
    expect(container.querySelector('.sr-only')).toBeNull();
    expect(container.querySelector('.summary-icon svg')).not.toBeNull();
    expect(container.querySelector('.summary-icon')).toHaveAttribute('aria-hidden', 'true');
  });
});

describe('DataTable hideBelow', () => {
  interface R { id: string; a: string }
  const cols: Column<R>[] = [
    { id: 'a', header: 'Always', cell: (r) => r.a },
    { id: 'w', header: 'Wide', cell: (r) => r.a, hideBelow: '2xl' },
    { id: 'u', header: 'Ultra', cell: (r) => r.a, hideBelow: '3xl' },
  ];
  it('marks 2xl / 3xl columns with hide-2xl / hide-3xl on header and cells', () => {
    const { container } = render(<MemoryRouter><DataTable columns={cols} rows={[{ id: '1', a: 'x' }]} rowKey={(r) => r.id} /></MemoryRouter>);
    expect(screen.getByRole('columnheader', { name: 'Wide', hidden: true })).toHaveClass('hide-2xl');
    expect(screen.getByRole('columnheader', { name: 'Ultra', hidden: true })).toHaveClass('hide-3xl');
    expect(container.querySelectorAll('td.hide-2xl')).toHaveLength(1);
    expect(container.querySelectorAll('td.hide-3xl')).toHaveLength(1);
    expect(screen.getByRole('columnheader', { name: 'Always' })).not.toHaveClass('hide-2xl');
  });
});
