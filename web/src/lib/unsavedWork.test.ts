import { describe, expect, it, vi } from 'vitest';
import { confirmSignOut, hasUnsavedWork, registerUnsavedWork, SIGN_OUT_UNSAVED_PROMPT, unsavedWorkReleased } from './unsavedWork';

describe('unsaved work registry', () => {
  it('signs out without asking when nothing is registered', () => {
    const ask = vi.fn(() => false);
    expect(hasUnsavedWork()).toBe(false);
    expect(confirmSignOut(ask)).toBe(true);
    expect(ask).not.toHaveBeenCalled();
  });

  it('asks while work is registered and honours the answer', () => {
    const off = registerUnsavedWork();
    const no = vi.fn(() => false);
    expect(confirmSignOut(no)).toBe(false);
    expect(no).toHaveBeenCalledWith(SIGN_OUT_UNSAVED_PROMPT);
    expect(unsavedWorkReleased()).toBe(false);
    expect(confirmSignOut(() => true)).toBe(true);
    expect(unsavedWorkReleased()).toBe(true);
    off();
    expect(hasUnsavedWork()).toBe(false);
  });

  it('counts several sources independently', () => {
    const a = registerUnsavedWork();
    const b = registerUnsavedWork();
    a();
    expect(hasUnsavedWork()).toBe(true);
    b();
    expect(hasUnsavedWork()).toBe(false);
  });
});
