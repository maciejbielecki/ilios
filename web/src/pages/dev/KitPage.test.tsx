import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { installLayout } from '../../test/layout';
import KitPage, { KitReadingPage } from './KitPage';

let layout: ReturnType<typeof installLayout>;
beforeEach(() => {
  localStorage.clear();
  layout = installLayout(1000);
});
afterEach(() => layout.restore());

describe('dev kit', () => {
  it('renders every stage-2 component in every container width without errors', () => {
    const { container } = render(<MemoryRouter><KitPage /></MemoryRouter>);
    for (const t of ['Summary', 'Type scale and grids', 'FlowDiagram: pipeline', 'FlowDiagram: columns', 'TreeDiagram', 'Lifecycle', 'SplitView']) {
      expect(screen.getByRole('heading', { name: t })).toBeInTheDocument();
    }
    expect(container.querySelectorAll('[data-frame]').length).toBeGreaterThanOrEqual(20);
    expect(screen.getAllByRole('tree').length).toBeGreaterThanOrEqual(4);
    expect(screen.getAllByRole('group', { name: /Who is told about what/ }).length).toBe(4);
    expect(container.querySelector('.dash-grid')).not.toBeNull();
    expect(screen.getByRole('region', { name: 'How this page works' })).toBeInTheDocument(); // first visit
  });

  it('renders the reading-width page with its aside', () => {
    const { container } = render(<MemoryRouter><KitReadingPage /></MemoryRouter>);
    expect(container.querySelector('.page-reading.has-aside')).not.toBeNull();
    expect(screen.getByRole('complementary', { name: 'About this form' })).toBeInTheDocument();
  });
});
