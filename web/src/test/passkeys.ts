import { vi } from 'vitest';

/**
 * A browser with passkeys: jsdom has none. `create` and `get` answer with a credential whose JSON is
 * `{id: 'new'}` / `{id: 'known'}`; replace them to let the browser refuse. The options reach them unchanged.
 */
export function browserWithPasskeys() {
  const credential = (id: string) => ({ toJSON: () => ({ id }) });
  const create = vi.fn(async (_: unknown): Promise<unknown> => credential('new'));
  const get = vi.fn(async (_: unknown): Promise<unknown> => credential('known'));
  vi.stubGlobal(
    'PublicKeyCredential',
    Object.assign(function PublicKeyCredential() {}, { parseCreationOptionsFromJSON: (o: unknown) => o, parseRequestOptionsFromJSON: (o: unknown) => o }),
  );
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: { create, get } });
  return { create, get };
}

export function browserWithoutPasskeys() {
  vi.stubGlobal('PublicKeyCredential', undefined);
  Reflect.deleteProperty(navigator, 'credentials');
}
