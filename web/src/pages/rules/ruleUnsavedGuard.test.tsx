import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, Link, Route, RouterProvider, Routes, useLocation, useNavigate } from 'react-router';
import { useState } from 'react';
import { hasUnsavedWork } from '../../lib/unsavedWork';
import { useUnsavedGuard } from './ruleUnsavedGuard';

// A data router (createMemoryRouter): `useBlocker` only exists there, and `router.navigate(-1)` is
// a POP exactly like the browser's Back button.

function Editor() {
  const [dirty, setDirty] = useState(false);
  const [text, setText] = useState('saved');
  const allowNext = useUnsavedGuard(dirty);
  const navigate = useNavigate();
  return (
    <div>
      <h1>editor</h1>
      <output aria-label="text">{text}</output>
      <button type="button" onClick={() => { setDirty(true); setText('edited'); }}>edit</button>
      <button type="button" onClick={() => setDirty(false)}>save</button>
      <button type="button" onClick={() => { setDirty(false); setText('saved'); }}>discard</button>
      <button type="button" onClick={() => { allowNext(); navigate('/rules/created', { replace: true }); }}>save-and-redirect</button>
      <button type="button" onClick={() => navigate('/elsewhere')}>programmatic</button>
    </div>
  );
}

function Where() {
  const l = useLocation();
  return <span data-testid="where">{l.pathname + l.search}</span>;
}

function setup() {
  const router = createMemoryRouter(
    [
      {
        path: '*',
        element: (
          <>
            <Where />
            <Routes_ />
          </>
        ),
      },
    ],
    { initialEntries: ['/rules?q=fi-b', '/rules/x'], initialIndex: 1 },
  );
  render(<RouterProvider router={router} />);
  return router;
}

function Routes_() {
  return (
    <Routes>
      <Route path="/rules" element={<div><h1>list</h1><Link to="/rules/x">open</Link></div>} />
      <Route path="/rules/x" element={<Editor />} />
      <Route path="/rules/created" element={<h1>created</h1>} />
      <Route path="/elsewhere" element={<h1>elsewhere</h1>} />
      <Route path="*" element={<h1>other</h1>} />
    </Routes>
  );
}

const pop = async (router: ReturnType<typeof setup>, delta: number) => {
  await act(async () => {
    await router.navigate(delta);
  });
};

describe('useUnsavedGuard with a data router', () => {
  let confirm: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('asks on Back, and "stay" keeps the editor, its text and the location', async () => {
    const router = setup();
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    await pop(router, -1);
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('unsaved changes'));
    expect(screen.getByRole('heading', { name: 'editor' })).toBeInTheDocument();
    expect(screen.getByLabelText('text')).toHaveTextContent('edited');
    expect(router.state.location.pathname).toBe('/rules/x');
    expect(screen.getByTestId('where')).toHaveTextContent('/rules/x');
    // the history position was restored: still guarded
    await pop(router, -1);
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(2));
    expect(screen.getByRole('heading', { name: 'editor' })).toBeInTheDocument();
  });

  it('"leave" completes the Back navigation', async () => {
    const router = setup();
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    confirm.mockReturnValue(true);
    await pop(router, -1);
    expect(await screen.findByRole('heading', { name: 'list' })).toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe('/rules?q=fi-b');
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it('asks on Forward as well', async () => {
    const router = setup();
    await pop(router, -1);
    expect(await screen.findByRole('heading', { name: 'list' })).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();
    await pop(router, 1);
    expect(await screen.findByRole('heading', { name: 'editor' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    await pop(router, -1);
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('heading', { name: 'editor' })).toBeInTheDocument();
  });

  it('blocks programmatic navigations from inside the editor', async () => {
    setup();
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    await userEvent.click(screen.getByRole('button', { name: 'programmatic' }));
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('heading', { name: 'editor' })).toBeInTheDocument();
    confirm.mockReturnValue(true);
    await userEvent.click(screen.getByRole('button', { name: 'programmatic' }));
    expect(await screen.findByRole('heading', { name: 'elsewhere' })).toBeInTheDocument();
  });

  it('does not ask when untouched, saved or discarded', async () => {
    const router = setup();
    await pop(router, -1);
    expect(await screen.findByRole('heading', { name: 'list' })).toBeInTheDocument();
    await pop(router, 1);
    await userEvent.click(await screen.findByRole('button', { name: 'edit' }));
    await userEvent.click(screen.getByRole('button', { name: 'save' }));
    await pop(router, -1);
    expect(await screen.findByRole('heading', { name: 'list' })).toBeInTheDocument();
    await pop(router, 1);
    await userEvent.click(await screen.findByRole('button', { name: 'edit' }));
    await userEvent.click(screen.getByRole('button', { name: 'discard' }));
    expect(screen.getByLabelText('text')).toHaveTextContent('saved');
    await pop(router, -1);
    expect(await screen.findByRole('heading', { name: 'list' })).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();
  });

  it('allowNext() lets the editor redirect itself without a prompt', async () => {
    setup();
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    await userEvent.click(screen.getByRole('button', { name: 'save-and-redirect' }));
    expect(await screen.findByRole('heading', { name: 'created' })).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();
  });

  it('registers unsaved work while dirty, for the sign-out confirmation', async () => {
    setup();
    expect(hasUnsavedWork()).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    expect(hasUnsavedWork()).toBe(true);
    await userEvent.click(screen.getByRole('button', { name: 'save' }));
    expect(hasUnsavedWork()).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'edit' }));
    cleanup();
    expect(hasUnsavedWork()).toBe(false);
  });
});
