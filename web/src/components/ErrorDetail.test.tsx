import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ErrorDetail } from './ErrorDetail';

describe('ErrorDetail', () => {
  it('renders nothing for empty input', () => {
    const { container } = render(<ErrorDetail raw="" />);
    expect(container).toBeEmptyDOMElement();
  });

  it('shows the summary and reveals the raw text on demand', async () => {
    render(<ErrorDetail raw="connect: os error 10061" />);
    expect(screen.getByText('The target refused the connection')).toBeInTheDocument();
    expect(screen.queryByText('connect: os error 10061')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(screen.getByText('connect: os error 10061')).toBeInTheDocument();
  });

  it('has no toggle when the summary equals the raw text', () => {
    render(<ErrorDetail raw="Something odd" />);
    expect(screen.queryByRole('button', { name: 'Details' })).not.toBeInTheDocument();
  });
});
