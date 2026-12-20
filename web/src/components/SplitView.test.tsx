import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useRef, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { installLayout } from '../test/layout';
import { SplitView, useSplitDocked } from './SplitView';

let layout: ReturnType<typeof installLayout> | undefined;
afterEach(() => layout?.restore());

function Demo({ initialOpen = true, onClose = () => {}, minWidth }: { initialOpen?: boolean; onClose?: () => void; minWidth?: number }) {
  const [open, setOpen] = useState(initialOpen);
  return (
    <SplitView open={open} onClose={() => { onClose(); setOpen(false); }} title="Event 4021" detail={<p>detail body</p>} minWidth={minWidth}>
      {(docked) => (
        <div>
          <button type="button" onClick={() => setOpen(true)}>row 1</button>
          <span>{docked ? 'mode: docked' : 'mode: drawer'}</span>
        </div>
      )}
    </SplitView>
  );
}

describe('SplitView', () => {
  it('docks the detail as a labelled complementary region on a wide container', () => {
    layout = installLayout(1800);
    const { container } = render(<Demo />);
    const pane = screen.getByRole('complementary', { name: 'Event 4021' });
    expect(within(pane).getByText('detail body')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    expect(container.querySelector('.split-view')).toHaveClass('has-pane');
  });

  it('shows the same detail in the Drawer on a narrower container', () => {
    layout = installLayout(1200);
    render(<Demo />);
    const dlg = screen.getByRole('dialog');
    expect(within(dlg).getByText('detail body')).toBeInTheDocument();
    expect(within(dlg).getByText('Event 4021')).toBeInTheDocument();
    expect(screen.queryByRole('complementary')).toBeNull();
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
  });

  it('switches mode when the container is resized, with the content shown once', () => {
    layout = installLayout(1800);
    render(<Demo />);
    layout.setWidth(1000);
    expect(screen.getAllByText('detail body')).toHaveLength(1);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    layout.setWidth(1700);
    expect(screen.getAllByText('detail body')).toHaveLength(1);
    expect(screen.getByRole('complementary')).toBeInTheDocument();
  });

  it('honours minWidth', () => {
    layout = installLayout(1200);
    render(<Demo minWidth={1000} />);
    expect(screen.getByRole('complementary')).toBeInTheDocument();
  });

  it('renders nothing for the detail while closed (the master has the whole width)', () => {
    layout = installLayout(1800);
    const { container } = render(<Demo initialOpen={false} />);
    expect(screen.queryByRole('complementary')).toBeNull();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(container.querySelector('.split-view')).not.toHaveClass('has-pane');
  });

  it('leaves the focus in the list when it opens docked', async () => {
    layout = installLayout(1800);
    const user = userEvent.setup();
    render(<Demo initialOpen={false} />);
    const row = screen.getByRole('button', { name: 'row 1' });
    await user.click(row);
    expect(screen.getByRole('complementary')).toBeInTheDocument();
    expect(row).toHaveFocus();
  });

  it('closes with the close button and puts the focus back in the list', async () => {
    layout = installLayout(1800);
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<Demo initialOpen={false} onClose={onClose} />);
    const row = screen.getByRole('button', { name: 'row 1' });
    await user.click(row);
    await user.click(screen.getByRole('button', { name: 'Close details' }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('complementary')).toBeNull();
    await Promise.resolve();
    expect(row).toHaveFocus();
  });

  it('closes with Escape from inside the pane', async () => {
    layout = installLayout(1800);
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<Demo onClose={onClose} />);
    within(screen.getByRole('complementary')).getByRole('button', { name: 'Close details' }).focus();
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes the drawer through onClose', async () => {
    layout = installLayout(900);
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<Demo onClose={onClose} />);
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('shows extra title-bar actions in the pane', () => {
    layout = installLayout(1800);
    render(
      <SplitView open onClose={() => {}} title="t" detail="d" actions={<button type="button">Pin</button>}>
        list
      </SplitView>,
    );
    expect(within(screen.getByRole('complementary')).getByRole('button', { name: 'Pin' })).toBeInTheDocument();
  });

  it('accepts plain children', () => {
    layout = installLayout(1800);
    render(<SplitView open={false} onClose={() => {}} title="t" detail="d">plain master</SplitView>);
    expect(screen.getByText('plain master')).toBeInTheDocument();
  });
});

describe('docking hysteresis', () => {
  it('docks from minWidth and undocks only below minWidth - 24 (opening the pane or a scrollbar cannot flip it)', () => {
    layout = installLayout(1400);
    render(<Demo />);
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
    layout.setWidth(1499); // just under: still the drawer
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
    layout.setWidth(1500);
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    layout.setWidth(1485); // a 15 px scrollbar appears: stays docked
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    layout.setWidth(1476); // exactly minWidth - 24: stays
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    layout.setWidth(1475);
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
    layout.setWidth(1485); // and back inside the band: stays a drawer
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
    layout.setWidth(1500);
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
  });

  it('uses the same band with a custom minWidth', () => {
    layout = installLayout(1000);
    render(<Demo minWidth={1000} />);
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    layout.setWidth(980);
    expect(screen.getByText('mode: docked')).toBeInTheDocument();
    layout.setWidth(975);
    expect(screen.getByText('mode: drawer')).toBeInTheDocument();
  });

  it('applies to useSplitDocked as well', () => {
    function P() {
      const ref = useRef<HTMLDivElement>(null);
      const d = useSplitDocked(ref);
      return <div ref={ref}>{d === null ? 'unknown' : d ? 'docked' : 'drawer'}</div>;
    }
    layout = installLayout(1510);
    render(<P />);
    expect(screen.getByText('docked')).toBeInTheDocument();
    layout.setWidth(1480);
    expect(screen.getByText('docked')).toBeInTheDocument();
    layout.setWidth(1470);
    expect(screen.getByText('drawer')).toBeInTheDocument();
    layout.setWidth(1490);
    expect(screen.getByText('drawer')).toBeInTheDocument();
  });
});

describe('useSplitDocked', () => {
  function WithRef({ min }: { min?: number }) {
    const ref = useRef<HTMLDivElement>(null);
    const docked = useSplitDocked(ref, min);
    return <div ref={ref}>{docked === null ? 'unknown' : docked ? 'docked' : 'drawer'}</div>;
  }
  function WithNumber({ min }: { min: number }) {
    return <main id="main"><Probe min={min} /></main>;
  }
  function Probe({ min }: { min: number }) {
    const docked = useSplitDocked(min);
    return <span>{docked === null ? 'unknown' : docked ? 'docked' : 'drawer'}</span>;
  }

  it('follows a ref to the container (default 1500 px)', () => {
    layout = installLayout(1600);
    render(<WithRef />);
    expect(screen.getByText('docked')).toBeInTheDocument();
    layout.setWidth(1400);
    expect(screen.getByText('drawer')).toBeInTheDocument();
  });

  it('takes a custom minimum', () => {
    layout = installLayout(1000);
    render(<WithRef min={900} />);
    expect(screen.getByText('docked')).toBeInTheDocument();
  });

  it('with a number it measures the main content area', () => {
    layout = installLayout(1600);
    render(<WithNumber min={1500} />);
    expect(screen.getByText('docked')).toBeInTheDocument();
    layout.setWidth(1000);
    expect(screen.getByText('drawer')).toBeInTheDocument();
  });
});

describe('placeholder pane and scrolling into view', () => {
  function Pinned({ keep = 2200 }: { keep?: number }) {
    const [open, setOpen] = useState(false);
    return (
      <SplitView open={open} onClose={() => setOpen(false)} title="Event 7" detail={<p>detail body</p>} placeholder={<p>Pick an event.</p>} keepPaneFrom={keep}>
        <button type="button" onClick={() => setOpen(true)}>row 1</button>
      </SplitView>
    );
  }

  it('keeps the pane present with the placeholder from keepPaneFrom: no close button, no title bar', () => {
    layout = installLayout(2300);
    const { container } = render(<Pinned />);
    const pane = screen.getByRole('complementary', { name: 'Details' });
    expect(within(pane).getByText('Pick an event.')).toBeInTheDocument();
    expect(within(pane).queryByRole('button')).toBeNull();
    expect(pane).toHaveClass('is-placeholder');
    expect(container.querySelector('.split-view')).toHaveClass('has-pane');
  });

  it('opens the real detail in the same column and returns to the placeholder on close', async () => {
    layout = installLayout(2300);
    const user = userEvent.setup();
    render(<Pinned />);
    await user.click(screen.getByRole('button', { name: 'row 1' }));
    const pane = screen.getByRole('complementary', { name: 'Event 7' });
    expect(within(pane).getByText('detail body')).toBeInTheDocument();
    expect(screen.queryByText('Pick an event.')).toBeNull();
    await user.click(within(pane).getByRole('button', { name: 'Close details' }));
    expect(screen.getByText('Pick an event.')).toBeInTheDocument();
    expect(screen.getAllByRole('complementary')).toHaveLength(1);
  });

  it('has no pane below keepPaneFrom, with hysteresis, and never without a placeholder', () => {
    layout = installLayout(2100);
    const { container } = render(<Pinned />);
    expect(screen.queryByRole('complementary')).toBeNull();
    expect(container.querySelector('.split-view')).not.toHaveClass('has-pane');
    layout.setWidth(2200);
    expect(screen.getByText('Pick an event.')).toBeInTheDocument();
    layout.setWidth(2180); // inside the 24 px band
    expect(screen.getByText('Pick an event.')).toBeInTheDocument();
    layout.setWidth(2170);
    expect(screen.queryByText('Pick an event.')).toBeNull();
  });

  it('does not render a pane for keepPaneFrom without a placeholder', () => {
    layout = installLayout(2500);
    render(<SplitView open={false} onClose={() => {}} title="t" detail="d" keepPaneFrom={2200}>list</SplitView>);
    expect(screen.queryByRole('complementary')).toBeNull();
  });

  it('scrolls the split into view when the pane opens far below the fold, without moving the focus', async () => {
    layout = installLayout(1800);
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    vi.stubGlobal('innerHeight', 1080);
    const rect = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({ top: 1014, bottom: 1500, left: 0, right: 0, width: 0, height: 0, x: 0, y: 1014, toJSON: () => ({}) } as DOMRect);
    const user = userEvent.setup();
    render(<Demo initialOpen={false} />);
    const row = screen.getByRole('button', { name: 'row 1' });
    await user.click(row);
    expect(scrollIntoView).toHaveBeenCalledWith({ block: 'start', behavior: 'smooth' });
    expect(row).toHaveFocus();
    rect.mockRestore();
    vi.unstubAllGlobals();
    delete (Element.prototype as unknown as Record<string, unknown>).scrollIntoView;
  });

  it('does not scroll when the pane is already in the upper third, and respects reduced motion', async () => {
    layout = installLayout(1800);
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    vi.stubGlobal('innerHeight', 1080);
    const rect = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({ top: 200, bottom: 600, left: 0, right: 0, width: 0, height: 0, x: 0, y: 200, toJSON: () => ({}) } as DOMRect);
    const user = userEvent.setup();
    const { unmount } = render(<Demo initialOpen={false} />);
    await user.click(screen.getByRole('button', { name: 'row 1' }));
    expect(scrollIntoView).not.toHaveBeenCalled();
    unmount();
    rect.mockReturnValue({ top: 900, bottom: 1500, left: 0, right: 0, width: 0, height: 0, x: 0, y: 900, toJSON: () => ({}) } as DOMRect);
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('reduce'), media: q, addEventListener: () => {}, removeEventListener: () => {} }));
    render(<Demo initialOpen={false} />);
    await user.click(screen.getByRole('button', { name: 'row 1' }));
    expect(scrollIntoView).toHaveBeenCalledWith({ block: 'start', behavior: 'auto' });
    rect.mockRestore();
    vi.unstubAllGlobals();
    delete (Element.prototype as unknown as Record<string, unknown>).scrollIntoView;
  });

  it('scrolls again when the page grows after the pane opened (the detail was still loading)', () => {
    layout = installLayout(1800);
    vi.useFakeTimers();
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    let docHeight = 1100;
    vi.spyOn(document.documentElement, 'scrollHeight', 'get').mockImplementation(() => docHeight);
    vi.stubGlobal('innerHeight', 1080);
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({ top: 834, bottom: 1400, left: 0, right: 0, width: 0, height: 0, x: 0, y: 834, toJSON: () => ({}) } as DOMRect);
    render(<Demo initialOpen={false} />);
    act(() => {
      screen.getByRole('button', { name: 'row 1' }).click();
    });
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    docHeight = 2300;
    act(() => {
      vi.advanceTimersByTime(60);
    });
    expect(scrollIntoView).toHaveBeenCalledTimes(2);
    window.dispatchEvent(new Event('wheel')); // the user takes over
    docHeight = 3300;
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(scrollIntoView).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete (Element.prototype as unknown as Record<string, unknown>).scrollIntoView;
  });

  it('is tall enough to scroll to the top only while docked with a pane open (has-open-pane)', async () => {
    layout = installLayout(1800);
    const user = userEvent.setup();
    const { container } = render(<Demo initialOpen={false} />);
    const root = container.querySelector('.split-view')!;
    expect(root).not.toHaveClass('has-open-pane');
    await user.click(screen.getByRole('button', { name: 'row 1' }));
    expect(root).toHaveClass('has-open-pane');
    layout.setWidth(1000); // drawer
    expect(root).not.toHaveClass('has-open-pane');
  });

  it('the placeholder state does not get it', () => {
    layout = installLayout(2300);
    const { container } = render(<Pinned />);
    expect(container.querySelector('.split-view')).toHaveClass('has-pane');
    expect(container.querySelector('.split-view')).not.toHaveClass('has-open-pane');
  });
});
