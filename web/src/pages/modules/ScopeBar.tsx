import type { ScopeType } from '../../api/types';
import { AgentSelect, SystemSelect } from '../../components/filters';
import { Select } from '../../components/ui';

export function ScopeBar({
  scopeType,
  scopeId,
  onChange,
}: {
  scopeType: ScopeType;
  scopeId: string;
  onChange: (t: ScopeType, id: string) => void;
}) {
  return (
    <div className="row">
      <span className="small muted">Applies to:</span>
      <Select
        aria-label="Applies to"
        value={scopeType}
        onChange={(e) => onChange(e.target.value as ScopeType, '')}
        options={[
          { value: 'global', label: 'All agents' },
          { value: 'system', label: 'One system' },
          { value: 'agent', label: 'One agent' },
        ]}
      />
      {scopeType === 'system' ? <SystemSelect value={scopeId} onChange={(v) => onChange('system', v)} required /> : null}
      {scopeType === 'agent' ? <AgentSelect value={scopeId} onChange={(v) => onChange('agent', v)} allLabel="Select an agent" /> : null}
      {scopeType !== 'global' && !scopeId ? (
        <span className="small faint scope-prompt" role="status">
          Choose {scopeType === 'system' ? 'a system' : 'an agent'} to see and change its settings
        </span>
      ) : null}
    </div>
  );
}

export const LAYER_NOTE = 'Settings for one agent win over those of its system, which win over the settings for all agents.';
