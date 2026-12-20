import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { MoreFilters } from './filters';
import { CopyButton, Disclosure, Drawer, LinkTabs, Modal, Select, Stat, Switch, Tabs, Term } from './ui';

describe('Disclosure', () => {
  it('toggles its body and reports aria-expanded', async () => {
    render(
      <Disclosure title="Details" count={3}>
        <p>inside</p>
      </Disclosure>,
    );
    const btn = screen.getByRole('button', { name: /Details/ });
    expect(btn).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('inside')).not.toBeInTheDocument();
    // No dangling reference while the region is not in the DOM.
    expect(btn).not.toHaveAttribute('aria-controls');
    await userEvent.click(btn);
    expect(btn).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('inside')).toBeInTheDocument();
    const controls = btn.getAttribute('aria-controls');
    expect(controls).toBeTruthy();
    expect(document.getElementById(controls!)).toContainElement(screen.getByText('inside'));
  });

  it('keeps actions outside the toggle', async () => {
    const onClick = vi.fn();
    render(
      <Disclosure title="T" actions={<button onClick={onClick}>Act</button>}>
        body
      </Disclosure>,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Act' }));
    expect(onClick).toHaveBeenCalled();
    expect(screen.getByRole('button', { name: /^T/ })).toHaveAttribute('aria-expanded', 'false');
  });
});

describe('Term', () => {
  it('exposes the explanation', () => {
    render(<Term help="Mean time to acknowledge">MTTA</Term>);
    expect(screen.getByLabelText('MTTA: Mean time to acknowledge')).toHaveAttribute('title', 'Mean time to acknowledge');
  });
});

describe('LinkTabs and Stat link', () => {
  it('marks the current route and hides hidden tabs', () => {
    render(
      <MemoryRouter initialEntries={['/b']}>
        <LinkTabs
          ariaLabel="Sections"
          tabs={[
            { to: '/a', label: 'A' },
            { to: '/b', label: 'B' },
            { to: '/c', label: 'C', hidden: true },
          ]}
        />
        <Stat label="Open" value={3} to="/incidents" />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'B' })).toHaveClass('active');
    expect(screen.getByRole('link', { name: 'A' })).not.toHaveClass('active');
    expect(screen.queryByRole('link', { name: 'C' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open/ })).toHaveAttribute('href', '/incidents');
  });
});

describe('Tabs keyboard stops', () => {
  it('has no tab stop but the active tab, and Tab lands on it after Shift+Tab', async () => {
    render(
      <>
        <button>before</button>
        <Tabs
          defaultValue="b"
          tabs={[
            { value: 'a', label: 'A', content: 'pa' },
            { value: 'b', label: 'B', content: 'pb' },
          ]}
        />
        <button>after</button>
      </>,
    );
    expect(screen.getByRole('tablist')).toHaveAttribute('tabindex', '-1');
    expect(screen.getByRole('tab', { name: 'A' })).toHaveAttribute('tabindex', '-1');
    expect(screen.getByRole('tab', { name: 'B' })).toHaveAttribute('tabindex', '0');
    await userEvent.tab();
    await userEvent.tab();
    expect(screen.getByRole('tab', { name: 'B' })).toHaveFocus();
    await userEvent.tab({ shift: true });
    expect(screen.getByRole('button', { name: 'before' })).toHaveFocus();
    await userEvent.tab();
    expect(screen.getByRole('tab', { name: 'B' })).toHaveFocus();
    await userEvent.keyboard('{ArrowLeft}');
    expect(screen.getByRole('tab', { name: 'A' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: 'A' })).toHaveAttribute('tabindex', '0');
  });
});

describe('MoreFilters', () => {
  it('starts closed with nothing active and opens on click', async () => {
    render(
      <MoreFilters activeCount={0}>
        <span>extra</span>
      </MoreFilters>,
    );
    expect(screen.queryByText('extra')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /More filters/ }));
    expect(screen.getByText('extra')).toBeInTheDocument();
  });

  it('starts open with active filters and offers to clear them', async () => {
    const onClear = vi.fn();
    render(
      <MoreFilters activeCount={2} onClear={onClear}>
        <span>extra</span>
      </MoreFilters>,
    );
    expect(screen.getByText('extra')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /More filters/ })).toHaveTextContent('2');
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(onClear).toHaveBeenCalled();
  });
});

describe('Switch and Select accessible names', () => {
  it('names a switch after its label by default, and by aria-label / aria-labelledby when given', () => {
    render(
      <>
        <Switch checked={false} onChange={() => {}} label="Enabled" />
        <Switch checked onChange={() => {}} label={<span className="sr-only">row text</span>} aria-label="Enable policy p1" />
        <span id="ext">External name</span>
        <Switch checked onChange={() => {}} label="x" aria-labelledby="ext" />
      </>,
    );
    expect(screen.getByRole('switch', { name: 'Enabled' })).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByRole('switch', { name: 'Enable policy p1' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByRole('switch', { name: 'External name' })).toBeInTheDocument();
  });

  it('passes aria-label through a Select', () => {
    render(<Select aria-label="Status" value="a" onChange={() => {}} options={['a', 'b']} />);
    expect(screen.getByRole('combobox', { name: 'Status' })).toHaveValue('a');
  });
});


describe('Modal description', () => {
  it('is described by its real description when one is given', () => {
    render(
      <Modal open onOpenChange={() => {}} title="Delete rule" description="This cannot be undone.">
        body
      </Modal>,
    );
    const dlg = screen.getByRole('dialog', { name: 'Delete rule' });
    expect(dlg).toHaveAccessibleDescription('This cannot be undone.');
  });

  it('has no description (and no hidden copy of the title) when none is given', () => {
    render(
      <Modal open onOpenChange={() => {}} title="Delete rule">
        body
      </Modal>,
    );
    const dlg = screen.getByRole('dialog', { name: 'Delete rule' });
    expect(dlg).not.toHaveAttribute('aria-describedby');
    expect(dlg).toHaveAccessibleDescription('');
  });
});

describe('Modal and Drawer focus return', () => {
  function Host({ kind, conditional }: { kind: 'modal' | 'drawer'; conditional?: boolean }) {
    const [open, setOpen] = useState(false);
    const [gone, setGone] = useState(false);
    const Comp = kind === 'modal' ? Modal : Drawer;
    const dialog = (
      <Comp open={open} onOpenChange={setOpen} title="Dlg">
        <button type="button" onClick={() => setGone(true)}>
          remove opener
        </button>
      </Comp>
    );
    return (
      <main>
        {gone ? null : (
          <button type="button" onClick={() => setOpen(true)}>
            Open it
          </button>
        )}
        {conditional ? (open ? dialog : null) : dialog}
      </main>
    );
  }

  for (const kind of ['modal', 'drawer'] as const) {
    for (const conditional of [false, true]) {
      const style = conditional ? 'mounted only while open' : 'always mounted';
      it(`${kind} (${style}): Escape and Close return focus to the opener`, async () => {
        render(<Host kind={kind} conditional={conditional} />);
        const opener = screen.getByRole('button', { name: 'Open it' });
        await userEvent.click(opener);
        await screen.findByRole('dialog');
        await userEvent.keyboard('{Escape}');
        await waitFor(() => expect(opener).toHaveFocus());
        await userEvent.click(opener);
        await userEvent.click(await screen.findByRole('button', { name: 'Close' }));
        await waitFor(() => expect(opener).toHaveFocus());
      });

      it(`${kind} (${style}): falls back to the main region when the opener was removed`, async () => {
        render(<Host kind={kind} conditional={conditional} />);
        await userEvent.click(screen.getByRole('button', { name: 'Open it' }));
        await userEvent.click(await screen.findByRole('button', { name: 'remove opener' }));
        await userEvent.keyboard('{Escape}');
        await waitFor(() => expect(screen.getByRole('main')).toHaveFocus());
      });
    }
  }
});

describe('CopyButton', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows "Copied" after a successful write', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    render(<CopyButton value="abc" />);
    await userEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(writeText).toHaveBeenCalledWith('abc');
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('handles a rejected write: rejection is caught, failure shown', async () => {
    const writeText = vi.fn().mockRejectedValue(new DOMException('denied', 'NotAllowedError'));
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    render(<CopyButton value="abc" />);
    await userEvent.click(screen.getByRole('button', { name: 'Copy' }));
    const btn = await screen.findByRole('button', { name: 'Copy failed: select and copy manually' });
    expect(btn).toHaveAttribute('title', 'Copy failed: select and copy manually');
    // an unhandled rejection would fail the whole vitest run ("Unhandled Rejection"), so reaching here proves it is caught
    await new Promise((r) => setTimeout(r, 10));
  });

  it('reports failure when the clipboard API does not exist', async () => {
    vi.stubGlobal('navigator', { ...navigator, clipboard: undefined });
    render(<CopyButton value="abc" />);
    await userEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(await screen.findByRole('button', { name: /Copy failed/ })).toBeInTheDocument();
  });
});
