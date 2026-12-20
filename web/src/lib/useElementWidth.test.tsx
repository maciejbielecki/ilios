import { render, screen } from '@testing-library/react';
import { useRef, useState } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { installLayout } from '../test/layout';
import { useElementWidth, useMeasuredWidth, useNarrow } from './useElementWidth';

function Width() {
  const ref = useRef<HTMLDivElement>(null);
  const w = useElementWidth(ref);
  return <div ref={ref}>{w === null ? 'unmeasured' : `w=${w}`}</div>;
}
function Narrow({ at }: { at: number }) {
  const ref = useRef<HTMLDivElement>(null);
  return <div ref={ref}>{useNarrow(ref, at) ? 'narrow' : 'wide'}</div>;
}

let layout: ReturnType<typeof installLayout> | undefined;
afterEach(() => layout?.restore());

describe('useElementWidth', () => {
  it('measures before the first paint and follows the observer', () => {
    layout = installLayout(640);
    render(<Width />);
    expect(screen.getByText('w=640')).toBeInTheDocument();
    layout.setWidth(300);
    expect(screen.getByText('w=300')).toBeInTheDocument();
  });

  it('disconnects its observer on unmount', () => {
    layout = installLayout(640);
    const { unmount } = render(<Width />);
    expect(layout.observers()).toBe(1);
    unmount();
    expect(layout.observers()).toBe(0);
  });

  it('measures once where there is no ResizeObserver', () => {
    layout = installLayout(500);
    // @ts-expect-error test: remove the observer the helper installed
    globalThis.ResizeObserver = undefined;
    render(<Width />);
    expect(screen.getByText('w=500')).toBeInTheDocument();
  });
});

describe('useNarrow', () => {
  it('switches below the threshold and needs a margin to switch back (no flapping)', () => {
    layout = installLayout(700);
    render(<Narrow at={600} />);
    expect(screen.getByText('wide')).toBeInTheDocument();
    layout.setWidth(590);
    expect(screen.getByText('narrow')).toBeInTheDocument();
    layout.setWidth(610); // above the threshold, inside the hysteresis band
    expect(screen.getByText('narrow')).toBeInTheDocument();
    layout.setWidth(630);
    expect(screen.getByText('wide')).toBeInTheDocument();
  });
});

describe('useElementWidth follows its element', () => {
  function Late() {
    const ref = useRef<HTMLDivElement>(null);
    const w = useElementWidth(ref);
    const [loading, setLoading] = useState(true);
    return (
      <div>
        <button type="button" onClick={() => setLoading(false)}>loaded</button>
        <output>{w === null ? 'unmeasured' : `w=${w}`}</output>
        {loading ? <p>loading</p> : <div ref={ref}>content</div>}
      </div>
    );
  }
  function Swap() {
    const ref = useRef<HTMLDivElement>(null);
    const w = useElementWidth(ref);
    const [k, setK] = useState('a');
    return (
      <div>
        <button type="button" onClick={() => setK('b')}>swap</button>
        <button type="button" onClick={() => setK('gone')}>remove</button>
        <output>{w === null ? 'unmeasured' : `w=${w}`}</output>
        {k === 'gone' ? null : <div key={k} ref={ref}>{k}</div>}
      </div>
    );
  }

  it('measures an element that mounts after the first render (a list inside a loading wrapper)', async () => {
    layout = installLayout(840);
    const { default: userEvent } = await import('@testing-library/user-event');
    render(<Late />);
    expect(screen.getByText('unmeasured')).toBeInTheDocument();
    expect(layout.observers()).toBe(0);
    await userEvent.setup().click(screen.getByRole('button', { name: 'loaded' }));
    expect(screen.getByText('w=840')).toBeInTheDocument();
    expect(layout.observers()).toBe(1);
    layout.setWidth(500);
    expect(screen.getByText('w=500')).toBeInTheDocument();
  });

  it('moves its observer to a replaced element and drops it when the element goes away', async () => {
    layout = installLayout(700);
    const { default: userEvent } = await import('@testing-library/user-event');
    const user = userEvent.setup();
    const { unmount } = render(<Swap />);
    expect(layout.observers()).toBe(1);
    await user.click(screen.getByRole('button', { name: 'swap' }));
    expect(layout.observers()).toBe(1); // the old one was disconnected, one for the new element
    layout.setWidth(650);
    expect(screen.getByText('w=650')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'remove' }));
    expect(layout.observers()).toBe(0);
    expect(screen.getByText('unmeasured')).toBeInTheDocument();
    unmount();
    expect(layout.observers()).toBe(0);
  });
});

describe('useMeasuredWidth', () => {
  function Callback() {
    const [ref, w] = useMeasuredWidth<HTMLDivElement>();
    const [show, setShow] = useState(false);
    return (
      <div>
        <button type="button" onClick={() => setShow((s) => !s)}>toggle</button>
        <output>{w === null ? 'unmeasured' : `w=${w}`}</output>
        {show ? <div ref={ref}>box</div> : null}
      </div>
    );
  }

  it('measures when the element appears, follows resizes and forgets it when it disappears', async () => {
    layout = installLayout(420);
    const { default: userEvent } = await import('@testing-library/user-event');
    const user = userEvent.setup();
    render(<Callback />);
    expect(screen.getByText('unmeasured')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'toggle' }));
    expect(screen.getByText('w=420')).toBeInTheDocument();
    expect(layout.observers()).toBe(1);
    layout.setWidth(380);
    expect(screen.getByText('w=380')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'toggle' }));
    expect(screen.getByText('unmeasured')).toBeInTheDocument();
    expect(layout.observers()).toBe(0);
  });
});
