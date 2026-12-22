import { useState } from 'react';
import { api } from '../../api/client';
import type { Agent } from '../../api/types';
import { BulkDialog, SelectionBar, type Selection } from '../../components/Bulk';
import { SystemSelect } from '../../components/filters';
import { Button, Field } from '../../components/ui';
import { t } from '../../i18n';

const INVALIDATE = ['/agents', '/systems', '/dashboard'];

/** The bar and dialogs for the ticked agents. A revoked identity is final: the server refuses any change to it. */
export function BulkAgents({ rows, sel }: { rows: readonly Agent[]; sel: Selection }) {
  const [dialog, setDialog] = useState<'move' | 'disable' | 'revoke' | null>(null);
  const [systemId, setSystemId] = useState('');
  const chosen = rows.filter((a) => sel.has(a.id));
  const usable = chosen.filter((a) => a.status !== 'revoked');
  const active = chosen.filter((a) => a.status === 'active');
  const item = (a: Agent) => ({ id: a.id, label: a.name || a.hostname || a.id.slice(0, 8) });
  const finish = (done: boolean) => {
    setDialog(null);
    if (done) sel.clear();
  };
  const leftOut = (n: number) => (n < chosen.length ? <p className="small muted" style={{ margin: 0 }}>{t('Selected agents this does not apply to are left out.')}</p> : null);
  return (
    <>
      <SelectionBar count={chosen.length} onClear={sel.clear}>
        <Button size="sm" disabled={usable.length === 0} onClick={() => setDialog('move')}>
          {t('Move to a system…')}
        </Button>
        <Button size="sm" disabled={active.length === 0} onClick={() => setDialog('disable')}>
          {t('Disable…')}
        </Button>
        <Button size="sm" variant="danger" disabled={usable.length === 0} onClick={() => setDialog('revoke')}>
          {t('Revoke…')}
        </Button>
      </SelectionBar>
      {dialog === 'move' ? (
        <BulkDialog title={t('Move agents: {count}', { count: usable.length })} items={usable.map(item)} confirmLabel={t('Move')} ready={!!systemId} invalidate={INVALIDATE} run={(id) => api.patch(`/agents/${id}`, { system_id: systemId })} onClose={finish}>
          <Field label={t('Target system')} htmlFor="bulk-system" required hint={t('The agents take over the module settings of this system.')}>
            <SystemSelect id="bulk-system" value={systemId} onChange={setSystemId} required />
          </Field>
          {leftOut(usable.length)}
        </BulkDialog>
      ) : null}
      {dialog === 'disable' ? (
        <BulkDialog title={t('Disable agents: {count}', { count: active.length })} items={active.map(item)} confirmLabel={t('Disable')} danger invalidate={INVALIDATE} run={(id) => api.post(`/agents/${id}/disable`)} onClose={finish}>
          <p style={{ margin: 0 }}>{t('These agents cannot connect until you enable them again. Meanwhile ILIOS does not watch these computers.')}</p>
          {leftOut(active.length)}
        </BulkDialog>
      ) : null}
      {dialog === 'revoke' ? (
        <BulkDialog title={t('Revoke agents: {count}', { count: usable.length })} items={usable.map(item)} confirmLabel={t('Revoke permanently')} danger invalidate={INVALIDATE} run={(id) => api.post(`/agents/${id}/revoke`)} onClose={finish}>
          <p style={{ margin: 0 }}>{t('These agents can never connect again with their present identity. To watch the computers again you have to add each of them anew. This cannot be undone.')}</p>
          {leftOut(usable.length)}
        </BulkDialog>
      ) : null}
    </>
  );
}
