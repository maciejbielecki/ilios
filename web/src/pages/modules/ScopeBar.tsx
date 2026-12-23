import type { ScopeType } from '../../api/types';
import { AgentSelect, SystemSelect } from '../../components/filters';
import { Select } from '../../components/ui';
import { t } from '../../i18n';

export function ScopeBar({
  scopeType,
  scopeId,
  onChange,
}: {
  scopeType: ScopeType;
  scopeId: string;
  onChange: (scope: ScopeType, id: string) => void;
}) {
  return (
    <div className="row">
      <span className="small muted">{t('Applies to:')}</span>
      <Select
        aria-label={t('Applies to')}
        value={scopeType}
        onChange={(e) => onChange(e.target.value as ScopeType, '')}
        options={[
          { value: 'global', label: t('All agents') },
          { value: 'system', label: t('One system') },
          { value: 'agent', label: t('One agent') },
        ]}
      />
      {scopeType === 'system' ? <SystemSelect value={scopeId} onChange={(v) => onChange('system', v)} required /> : null}
      {scopeType === 'agent' ? <AgentSelect value={scopeId} onChange={(v) => onChange('agent', v)} allLabel={t('Select an agent')} /> : null}
      {scopeType !== 'global' && !scopeId ? (
        <span className="small faint scope-prompt" role="status">
          {scopeType === 'system' ? t('Choose a system to see and change its settings') : t('Choose an agent to see and change its settings')}
        </span>
      ) : null}
    </div>
  );
}

export const LAYER_NOTE = t('Settings for one agent win over those of its system, which win over the settings for all agents.');
