import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable, SpacerRow, type Column } from './DataTable';

interface Row {
  id: number;
  name: string;
}

const columns: Column<Row>[] = [{ id: 'name', header: 'Name', cell: (r) => r.name, sortValue: (r) => r.id }];
const make = (n: number): Row[] => Array.from({ length: n }, (_, i) => ({ id: i + 1, name: `row-${i + 1}` }));

describe('DataTable pageSize', () => {
  it('shows one page with a footer and moves between pages', async () => {
    render(<DataTable columns={columns} rows={make(25)} rowKey={(r) => String(r.id)} pageSize={10} />);
    expect(screen.getAllByRole('row')).toHaveLength(11);
    expect(screen.getByText('1–10 of 25')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByText('11–20 of 25')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getAllByRole('row')).toHaveLength(6);
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
  });

  it('has no footer when rows fit on one page', () => {
    render(<DataTable columns={columns} rows={make(5)} rowKey={(r) => String(r.id)} pageSize={10} />);
    expect(screen.queryByRole('navigation', { name: 'Pagination' })).not.toBeInTheDocument();
  });

  it('sorts before paging', async () => {
    render(<DataTable columns={columns} rows={make(25)} rowKey={(r) => String(r.id)} pageSize={10} />);
    await userEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(screen.getByText('row-25')).toBeInTheDocument();
    expect(screen.queryByText('row-1')).not.toBeInTheDocument();
  });

  it('returns to a valid page when the rows shrink', async () => {
    const { rerender } = render(<DataTable columns={columns} rows={make(25)} rowKey={(r) => String(r.id)} pageSize={10} />);
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    rerender(<DataTable columns={columns} rows={make(8)} rowKey={(r) => String(r.id)} pageSize={10} />);
    expect(screen.getByText('row-1')).toBeInTheDocument();
    expect(screen.getAllByRole('row')).toHaveLength(9);
  });
});

describe('DataTable layout with responsive columns', () => {
  const cols: Column<Row>[] = [
    { id: 'name', header: 'Name', cell: (r) => r.name },
    { id: 'a', header: 'A', cell: () => 'a', hideBelow: 'lg', width: 80 },
    { id: 'b', header: 'B', cell: () => 'b', hideBelow: 'md' },
  ];

  it('renders virtualisation spacers as one cell per column, with the column classes and no colSpan', () => {
    // jsdom has no layout, so the virtualizer renders nothing: use the exported spacer row directly.
    const { container } = render(
      <table>
        <tbody>
          <SpacerRow columns={cols} height={120} />
        </tbody>
      </table>,
    );
    const cells = container.querySelectorAll('tr.table-spacer > td');
    expect(cells).toHaveLength(cols.length);
    expect(cells[0]).not.toHaveClass('hide-lg');
    expect(cells[1]).toHaveClass('hide-lg');
    expect(cells[2]).toHaveClass('hide-md');
    cells.forEach((c) => expect(c).not.toHaveAttribute('colspan'));
  });

  it('renders the empty state as a sibling block after the table: header kept, empty body, no colSpan or row', () => {
    const { container } = render(<DataTable columns={cols} rows={[]} rowKey={(r) => String(r.id)} empty={<><p>Nothing here</p><a href="/x">Open settings</a></>} />);
    const empty = screen.getByRole('status');
    expect(empty).toHaveClass('table-empty');
    expect(empty).toContainElement(screen.getByText('Nothing here'));
    expect(empty).toContainElement(screen.getByRole('link', { name: 'Open settings' }));
    const table = container.querySelector('table')!;
    expect(table.nextElementSibling).toBe(empty);
    expect(empty.parentElement).toHaveClass('table-wrap');
    expect(container.querySelector('[colspan]')).toBeNull();
    expect(container.querySelectorAll('thead th')).toHaveLength(3);
    expect(container.querySelectorAll('tbody tr')).toHaveLength(0);
    expect(container.querySelector('td')).toBeNull();
  });

  it('shows no empty state when there are rows', () => {
    render(<DataTable columns={cols} rows={make(2)} rowKey={(r) => String(r.id)} />);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('defaults the empty text', () => {
    render(<DataTable columns={cols} rows={[]} rowKey={(r) => String(r.id)} />);
    expect(screen.getByText('No entries.')).toBeInTheDocument();
  });
});

describe('DataTable column maxWidth', () => {
  interface R2 { id: string; title: string; tags: string }
  const rows: R2[] = [{ id: 'a', title: 'A very long title that would take 2699 px in a stretched table', tags: 'one' }];
  const base: Column<R2>[] = [
    { id: 'title', header: 'Title', cell: (r) => r.title, maxWidth: 480, nowrap: true },
    { id: 'tags', header: 'Tags', cell: (r) => r.tags, maxWidth: 160 },
  ];
  afterEach(() => vi.unstubAllGlobals());

  it('caps header and cells with an inline max-width and marks the cells', () => {
    const { container } = render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    const th = container.querySelectorAll('th');
    expect(th[0]).toHaveStyle({ maxWidth: '480px' });
    expect(th[1]).toHaveStyle({ maxWidth: '160px' });
    const td = container.querySelectorAll('td');
    expect(td[0]).toHaveStyle({ maxWidth: '480px' });
    expect(td[0]).toHaveClass('has-max', 'nowrap');
    expect(td[1]).toHaveClass('has-max');
    expect(td[1]).not.toHaveClass('nowrap');
  });

  it('does not cap columns without maxWidth', () => {
    const { container } = render(<DataTable columns={[{ id: 'x', header: 'X', cell: () => 'x' }]} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('td')).not.toHaveClass('has-max');
    expect(container.querySelector('td')!.style.maxWidth).toBe('');
  });

  it('ends at the sum of its columns (table-fit) when every visible column is capped or fixed', () => {
    const { container, rerender } = render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')).toHaveClass('table-fit');
    rerender(<DataTable columns={[...base, { id: 'w', header: 'W', cell: () => 'w', width: 90 }]} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')).toHaveClass('table-fit');
    rerender(<DataTable columns={[...base, { id: 'w', header: 'W', cell: () => 'w', width: '20%' }]} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')).not.toHaveClass('table-fit');
    rerender(<DataTable columns={[...base, { id: 'u', header: 'U', cell: () => 'u' }]} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')).not.toHaveClass('table-fit'); // the uncapped column takes what is left over
  });

  it('ignores an uncapped column that is hidden at this viewport', () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q === '(max-width: 2559px)' || q === '(max-width: 1919px)' || q === '(max-width: 1599px)' || q === '(max-width: 1439px)', media: q, addEventListener: () => {}, removeEventListener: () => {} }));
    const cols: Column<R2>[] = [...base, { id: 'u', header: 'U', cell: () => 'u', hideBelow: '3xl' }];
    const { container } = render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')).toHaveClass('table-fit');
  });

  it('puts the full text into the title on hover when the cell box is cut, and not otherwise', () => {
    const { container } = render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    const td = container.querySelector('td') as HTMLElement;
    const box = td.querySelector('.cell-box') as HTMLElement;
    Object.defineProperty(box, 'scrollWidth', { configurable: true, value: 900 });
    Object.defineProperty(box, 'clientWidth', { configurable: true, value: 460 });
    fireEvent.mouseEnter(td);
    expect(td).toHaveAttribute('title', rows[0]!.title);
    Object.defineProperty(box, 'scrollWidth', { configurable: true, value: 300 });
    fireEvent.mouseEnter(td);
    expect(td).not.toHaveAttribute('title');
  });

  it('carries the cap (and the floor of a px width) on a box inside the cell, in the header too', () => {
    const cols: Column<R2>[] = [
      { id: 'title', header: 'Title', cell: (r) => r.title, maxWidth: 240, nowrap: true },
      { id: 'tags', header: 'Tags', cell: (r) => r.tags, maxWidth: 160 },
      { id: 'st', header: 'Status', cell: () => 'ok', width: 128, nowrap: true },
      { id: 'free', header: 'Free', cell: () => 'free' },
    ];
    const { container } = render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    const box = (sel: string) => container.querySelector(sel + ' .cell-box') as HTMLElement | null;
    expect(box('td[data-col="title"]')!.style.getPropertyValue('--col-max')).toBe('240px');
    expect(box('td[data-col="title"]')).toHaveClass('nowrap');
    expect(box('td[data-col="tags"]')).not.toHaveClass('nowrap'); // wraps inside its cap
    expect(box('td[data-col="st"]')!.style.getPropertyValue('--col-min')).toBe('128px');
    expect(box('td[data-col="st"]')!.style.getPropertyValue('--col-max')).toBe('');
    expect(box('th[data-col="title"]')).toHaveClass('th-box', 'nowrap');
    expect(box('th[data-col="title"]')!.style.getPropertyValue('--col-max')).toBe('240px');
    expect(container.querySelector('td[data-col="free"] .cell-box')).toBeNull(); // nothing wrapped without cap or px width
  });

  it('is shrink-to-fit (table-shrink) whenever a visible column is capped, and hands no header cell a width', () => {
    const { container, rerender } = render(<DataTable columns={[...base, { id: 'u', header: 'U', cell: () => 'u' }]} rows={rows} rowKey={(r) => r.id} />);
    const table = container.querySelector('table')!;
    expect(table).toHaveClass('table-shrink');
    expect(table).not.toHaveClass('table-fit'); // one column is uncapped
    expect(container.querySelector<HTMLElement>('th[data-col="title"]')!.style.width).toBe('');
    rerender(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    expect(table).toHaveClass('table-shrink', 'table-fit');
    rerender(<DataTable columns={[{ id: 'u', header: 'U', cell: () => 'u' }]} rows={rows} rowKey={(r) => r.id} />);
    expect(table).not.toHaveClass('table-shrink'); // no cap: the table is 100% wide as before
  });

  it('content-sizes capped boxes (is-capped) so a wrapping column is not squeezed to its longest word', () => {
    const { container } = render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('td[data-col="tags"] .cell-box')).toHaveClass('is-capped');
  });

  it('a grow column: 100% wide table, only that column takes the excess, every other column is a content box', () => {
    const cols: Column<R2>[] = [
      { id: 'a', header: 'A', cell: () => 'a', width: 110 },
      { id: 'title', header: 'Title', cell: (r) => <span className="truncate">{r.title}</span>, grow: true, maxWidth: 50, className: 'cell-grow' },
      { id: 'u', header: 'Uncapped', cell: () => 'short' },
      { id: 'tags', header: 'Tags', cell: (r) => r.tags, maxWidth: 120 },
    ];
    const { container } = render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    const table = container.querySelector('table')!;
    expect(table).toHaveClass('table-grow');
    expect(table).not.toHaveClass('table-shrink');
    expect(container.querySelector<HTMLElement>('th[data-col="title"]')!.style.width).toBe('100%');
    expect(container.querySelector('th[data-col="title"]')).toHaveClass('is-grow');
    expect(container.querySelector('td[data-col="title"]')).toHaveClass('is-grow');
    expect(container.querySelector('td[data-col="title"] .cell-box')).toBeNull(); // its own cap is ignored
    expect(container.querySelector('td[data-col="u"] .cell-box')).toHaveClass('is-capped'); // hugs its content
    expect(container.querySelector('td[data-col="a"] .cell-box')!.getAttribute('style')).toContain('--col-min: 110px');
    expect(container.querySelector('td[data-col="tags"] .cell-box')!.getAttribute('style')).toContain('--col-max: 120px');
  });

  it('only the first grow column grows', () => {
    const cols: Column<R2>[] = [
      { id: 'a', header: 'A', cell: () => 'a', grow: true },
      { id: 'b', header: 'B', cell: () => 'b', grow: true },
    ];
    const { container } = render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelectorAll('th.is-grow')).toHaveLength(1);
    expect(container.querySelector('th[data-col="a"]')).toHaveClass('is-grow');
  });

  it('applies the table-level maxWidth as --table-max and names the table and its columns for tests', () => {
    render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} maxWidth={1800} testId="t1" />);
    const table = screen.getByTestId('t1');
    expect(table.style.getPropertyValue('--table-max')).toBe('1800px');
    expect(table).toHaveClass('has-table-max');
    expect(screen.getByTestId('t1-col-title')).toHaveAttribute('data-col', 'title');
    expect(screen.getByTestId('t1-col-tags')).toBeInTheDocument();
  });

  it('has no table max-width by default', () => {
    const { container } = render(<DataTable columns={base} rows={rows} rowKey={(r) => r.id} />);
    expect(container.querySelector('table')!.style.getPropertyValue('--table-max')).toBe('');
    expect(container.querySelector('table')).not.toHaveClass('has-table-max');
  });

  it('keeps virtualisation spacers free of caps so header and cell offsets stay at 0', () => {
    const { container } = render(
      <table><tbody><SpacerRow columns={base} height={100} /></tbody></table>,
    );
    container.querySelectorAll('td').forEach((c) => expect(c.style.maxWidth).toBe(''));
  });
});

describe('controls inside a clickable row', () => {
  const setup = () => {
    const onRow = vi.fn();
    const onButton = vi.fn();
    const cols: Column<Row>[] = [
      { id: 'name', header: 'Name', cell: (r) => <span>{r.name}</span> },
      { id: 'host', header: 'Host', cell: () => <a href="#host">host-1</a> },
      { id: 'act', header: '', cell: () => <button type="button" onClick={onButton}><span>Delete</span></button> },
    ];
    render(<DataTable columns={cols} rows={make(1)} rowKey={(r) => String(r.id)} onRowClick={onRow} />);
    return { onRow, onButton };
  };

  it('a click on a link or a button does not open the row; a click on the text does', async () => {
    const { onRow, onButton } = setup();
    await userEvent.click(screen.getByRole('link', { name: 'host-1' }));
    await userEvent.click(screen.getByText('Delete'));
    expect(onButton).toHaveBeenCalledTimes(1);
    expect(onRow).not.toHaveBeenCalled();
    await userEvent.click(screen.getByText('row-1'));
    expect(onRow).toHaveBeenCalledTimes(1);
  });

  it('Enter and Space on a link or a button stay with it; Enter on the row opens it', async () => {
    const { onRow, onButton } = setup();
    screen.getByRole('link', { name: 'host-1' }).focus();
    await userEvent.keyboard('{Enter}');
    screen.getByRole('button', { name: 'Delete' }).focus();
    await userEvent.keyboard('{Enter}');
    await userEvent.keyboard(' ');
    expect(onButton).toHaveBeenCalledTimes(2);
    expect(onRow).not.toHaveBeenCalled();
    screen.getByText('row-1').closest('tr')!.focus();
    await userEvent.keyboard('{Enter}');
    expect(onRow).toHaveBeenCalledTimes(1);
  });
});
