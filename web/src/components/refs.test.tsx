import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AgentRef, IncidentRef, SystemRef } from './refs';
import { AgentLink, SystemLink } from '../pages/incidents/EntityRef';

const ID = '3f2c9a10-7b4e-4d55-9a0e-5b1c2d3e4f50';
const wrap = (ui: React.ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>);

describe('reference links', () => {
  it('title a system by its name, not its UUID', () => {
    wrap(<SystemRef id={ID} name="db-prod-01" />);
    expect(screen.getByRole('link', { name: 'db-prod-01' })).toHaveAttribute('title', 'db-prod-01');
  });

  it('title an agent by name and host', () => {
    wrap(<AgentRef id={ID} name="win-e2e" host="WIN-HOST-01" />);
    expect(screen.getByRole('link', { name: 'win-e2e' })).toHaveAttribute('title', 'win-e2e · WIN-HOST-01');
  });

  it('title an agent by its name alone when the host is the same or unknown', () => {
    wrap(<AgentRef id={ID} name="win-e2e" host="win-e2e" />);
    expect(screen.getByRole('link', { name: 'win-e2e' })).toHaveAttribute('title', 'win-e2e');
  });

  it('fall back to the id only where the visible text is the (short) id', () => {
    wrap(
      <>
        <SystemRef id={ID} />
        <AgentRef id={ID} />
      </>,
    );
    for (const l of screen.getAllByRole('link')) {
      expect(l).toHaveTextContent('3f2c9a10');
      expect(l).toHaveAttribute('title', ID);
    }
  });

  it('title an incident by ref and title, never by its UUID', () => {
    wrap(<IncidentRef id={ID} ref="INC-000007" title="Ransomware on db-1" />);
    const l = screen.getByRole('link', { name: 'INC-000007' });
    expect(l).toHaveAttribute('title', 'INC-000007 · Ransomware on db-1');
  });

  it('give an incident link with a ref but no title no tooltip; the short id keeps the full id', () => {
    wrap(
      <>
        <IncidentRef id={ID} number={7} />
        <IncidentRef id={ID} />
      </>,
    );
    const [a, b] = screen.getAllByRole('link');
    expect(a).not.toHaveAttribute('title');
    expect(b).toHaveAttribute('title', ID);
  });

  it('title entity links by name (agents: name · host), the id only for a short-id label', () => {
    wrap(
      <>
        <SystemLink id={ID} name="db-prod-01" />
        <AgentLink id={ID} name="win-e2e" host="WIN-HOST-01" />
        <SystemLink id={ID} />
      </>,
    );
    const [s, a, bare] = screen.getAllByRole('link');
    expect(s).toHaveAttribute('title', 'db-prod-01');
    expect(a).toHaveAttribute('title', 'win-e2e · WIN-HOST-01');
    expect(bare).toHaveAttribute('title', ID);
  });
});
