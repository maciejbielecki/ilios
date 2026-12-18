import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ServerModule } from '../../api/types';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import modulesJson from '../../test/fixtures/modules/modules.json';
import ModulesPage, { toggleBlockReason } from './ModulesPage';

const modules = modulesJson as unknown as ServerModule[];
const byId = (id: string) => modules.find((m) => m.id === id)!;

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [...extra, { path: '/modules', body: modules }, { path: '/modules/signers', body: [] }];
}

const sw = (name: string) => screen.getByRole('switch', { name: `Enable ${name}` });

describe('Modules — server modules & plugins', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('explains why a module cannot be toggled', () => {
    expect(toggleBlockReason(byId('core.server'))).toMatch(/cannot be disabled/);
    expect(toggleBlockReason(byId('core.incidents'))).toMatch(/always on/);
    // detect.* modules can be switched: the server flag says so
    expect(toggleBlockReason(byId('detect.rules'))).toBeNull();
    expect(toggleBlockReason(byId('notify.webhook'))).toBeNull();
    const plugin: ServerModule = { ...byId('notify.webhook'), id: 'example.plugin', source: 'plugin', enabled: false, signature_status: 'unsigned', toggle_supported: true };
    expect(toggleBlockReason(plugin)).toMatch(/signature is verified/);
    expect(toggleBlockReason({ ...plugin, signature_status: 'verified' })).toBeNull();
  });

  it('disables only the switches the server refuses', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText('core.server');
    expect(sw(byId('core.server').name)).toBeDisabled();
    expect(sw(byId('core.incidents').name)).toBeDisabled();
    expect(sw(byId('detect.rules').name)).toBeEnabled();
    expect(sw(byId('notify.webhook').name)).toBeEnabled();
  });

  it('shows a 409 refusal from the server with its code and message', async () => {
    const wh = byId('notify.webhook');
    const { calls } = mockServer(
      routes([
        {
          method: 'PATCH',
          path: `/modules/${wh.id}`,
          status: 409,
          body: apiError('toggle_not_supported', 'this pipeline module is always on'),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText(wh.id);
    await userEvent.click(sw(wh.name));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('toggle_not_supported');
    expect(alert).toHaveTextContent('this pipeline module is always on');
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ enabled: false });
  });

  it('shows the server reason when a plugin upload is rejected', async () => {
    const { calls } = mockServer(
      routes([
        {
          method: 'POST',
          path: '/modules/install',
          status: 422,
          body: apiError('validation_failed', 'invalid input', { fields: { file: 'not a plugin package (missing manifest)' } }),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    const input = await screen.findByLabelText('Plugin package');
    fireEvent.change(input, { target: { files: [new File(['garbage'], 'bad.ilpkg')] } });
    await userEvent.click(screen.getByRole('button', { name: /Upload/ }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Upload rejected');
    expect(alert).toHaveTextContent('missing manifest');
    const post = calls.find((c) => c.method === 'POST' && c.path === '/modules/install');
    expect(post?.body).toBeInstanceOf(FormData);
    expect((post?.body as FormData).get('file')).toBeInstanceOf(File);
  });

  it('viewers get no install panel and no usable switches', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ModulesPage />, { url: '/modules?tab=server' });
    await screen.findByText('notify.webhook');
    expect(screen.queryByLabelText('Plugin package')).not.toBeInTheDocument();
    expect(sw(byId('notify.webhook').name)).toBeDisabled();
  });
});
