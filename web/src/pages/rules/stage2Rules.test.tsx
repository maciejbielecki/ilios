import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import RuleEditorPage from './RuleEditorPage';
import RulesPage from './RulesPage';

const empty = { items: [], total: 0, limit: 500, offset: 0 };
const catalog = [{ id: 'windows.process', name: 'Process monitor', agents_reporting: 1, health_summary: { windows: { agents: 1, off: 1, working: 0, limited: 0, needs_attention: 0, not_available: 0 } } }];
const agents = { items: [{ id: 'a1', name: 'DESKTOP-1', hostname: 'DESKTOP-1', os_family: 'windows', status: 'active', online: true }], total: 1, limit: 500, offset: 0 };

describe('Rules list: summary, guide, can-fire', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('opens with a sentence and the guide, and names what it cannot prove', async () => {
    mockServer([{ path: '/rules', body: fx.rulesList }, { path: '/pipeline/stats', body: fx.pipelineStats }, { path: '/agents', body: fx.agents }, { path: '/systems', body: empty }]);
    renderPage(<RulesPage />, { url: '/rules' });
    expect(await screen.findByText(/rules? (is|are) on/)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'How detection rules work' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    expect(within(table).getAllByText(/^Yes, \d+ hosts?$|^No .* host|Turned off/).length).toBeGreaterThan(0);
  });
});

describe('Rule editor: how this rule fits', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('follows the YAML and warns when the data source is off', async () => {
    mockServer([{ path: '/agents', body: agents }, { path: '/systems', body: empty }, { path: '/module-catalog', body: catalog }, { path: '/notifications/policies', body: [] }]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    await screen.findByText('How this rule fits');
    const fit = screen.getByText('How this rule fits').closest('.panel') as HTMLElement;
    expect(await within(fit).findByText('process events')).toBeInTheDocument();
    expect(await within(fit).findByText(/Process monitor off on 1 of 1 host/)).toBeInTheDocument();
    expect(within(fit).getByText(/a medium detection/)).toBeInTheDocument();
    expect(await within(fit).findByText(/No notification policy covers this severity/)).toBeInTheDocument();
    const box = screen.getByLabelText('Rule YAML');
    await userEvent.clear(box);
    await userEvent.click(box);
    await userEvent.paste('severity: critical\ndetect:\n  match:\n    category: file\n    action: file_modify\n');
    expect(await within(fit).findByText('file events')).toBeInTheDocument();
    expect(within(fit).getByText(/a critical detection/)).toBeInTheDocument();
  });
});
