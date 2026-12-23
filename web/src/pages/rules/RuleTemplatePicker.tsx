// "Start from a template" strip above the editor of a new rule.

import { useState } from 'react';
import { Button, Modal, Panel } from '../../components/ui';
import { RULE_TEMPLATES, type RuleTemplate } from './ruleTemplates';
import './ruleEditor.css';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export function RuleTemplatePicker({
  activeId,
  edited,
  onPick,
}: {
  /** Template the editor content currently comes from (null when it was drafted from an event or typed). */
  activeId: string | null;
  /** The user changed the content: replacing it needs a confirmation. */
  edited: boolean;
  onPick: (template: RuleTemplate) => void;
}) {
  const [pending, setPending] = useState<RuleTemplate | null>(null);
  return (
    <Panel title={t('Start from a template')}>
      <p className="muted small" style={{ marginTop: 0 }}>
        {t('Pick the kind of rule you want; the editor is filled with a working example, including tests. Change the names and values, then press Validate.')}
      </p>
      <div className="rule-templates" role="group" aria-label={t('Rule templates')}>
        {RULE_TEMPLATES.map((template) => (
          <button
            key={template.id}
            type="button"
            className="rule-template"
            aria-pressed={template.id === activeId}
            onClick={() => (edited && template.id !== activeId ? setPending(template) : onPick(template))}
          >
            <span className="rule-template-name">{template.name}</span>
            <span className="rule-template-when">{template.when}</span>
          </button>
        ))}
      </div>
      <Modal
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={t('Replace the editor content?')}
        description={t('You changed the rule in the editor. Choosing a template replaces it.')}
        footer={
          <>
            <Button onClick={() => setPending(null)}>{t('Keep my rule')}</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (pending) onPick(pending);
                setPending(null);
              }}
            >
              {t('Replace with template')}
            </Button>
          </>
        }
      >
        {pending ? (
          <p style={{ margin: 0 }}>
            <T text="The template {name} will overwrite what is in the editor now." values={{ name: <strong>{pending.name}</strong> }} />
          </p>
        ) : null}
      </Modal>
    </Panel>
  );
}
