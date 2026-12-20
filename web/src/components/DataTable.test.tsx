import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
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
