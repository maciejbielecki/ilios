import { beforeEach, describe, expect, it } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router';
import { resetUrlStatePending, useUrlState } from './urlState';

type Api = ReturnType<typeof useUrlState<'agent' | 'severity' | 'q'>>;
let api: Api;

function Probe() {
  api = useUrlState({ agent: '', severity: '', q: '' });
  return <output data-testid="search">{useLocation().search}</output>;
}

const search = () => new URLSearchParams(screen.getByTestId('search').textContent ?? '');

describe('useUrlState', () => {
  beforeEach(() => resetUrlStatePending());

  it('composes two updates made back-to-back (before any re-render)', () => {
    render(<MemoryRouter initialEntries={['/x?keep=1']}><Probe /></MemoryRouter>);
    act(() => {
      api[1]({ agent: 'a1' });
      api[1]({ severity: 'high' });
    });
    expect(Object.fromEntries(search())).toEqual({ keep: '1', agent: 'a1', severity: 'high' });
    expect(api[0]).toMatchObject({ agent: 'a1', severity: 'high' });
  });

  it('composes an update that follows in a later task while the render still shows the old URL', async () => {
    render(<MemoryRouter initialEntries={['/x']}><Probe /></MemoryRouter>);
    const update = api[1];
    act(() => update({ severity: 'high' }));
    // a stale caller (closure from before the re-render) still builds on the latest write
    act(() => update({ q: 'ssh' }));
    expect(Object.fromEntries(search())).toEqual({ severity: 'high', q: 'ssh' });
  });

  it('removes values that equal their default or are empty, and keeps working after a re-render', () => {
    render(<MemoryRouter initialEntries={['/x?agent=a1&severity=high']}><Probe /></MemoryRouter>);
    act(() => {
      api[1]({ agent: '' });
      api[1]({ severity: 'high', q: 'x' });
    });
    expect(Object.fromEntries(search())).toEqual({ severity: 'high', q: 'x' });
    act(() => api[1]({ q: null }));
    expect(Object.fromEntries(search())).toEqual({ severity: 'high' });
  });
});
