import { afterEach, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as i18n from '../i18n';
import { LanguageSwitch } from './LanguageSwitch';

afterEach(() => vi.restoreAllMocks());

it('offers each language in its own name, marks the current one and asks for the other', async () => {
  const choose = vi.spyOn(i18n, 'chooseLanguage').mockImplementation(() => undefined);
  render(<LanguageSwitch />);
  expect(screen.getByRole('button', { name: 'English' })).toHaveAttribute('aria-pressed', 'true');
  const polish = screen.getByRole('button', { name: 'Polski' });
  expect(polish).toHaveAttribute('aria-pressed', 'false');
  expect(polish).toHaveAttribute('lang', 'pl');
  await userEvent.click(polish);
  expect(choose).toHaveBeenCalledWith('pl');
});
