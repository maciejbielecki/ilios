// "Start from a template" strip above the editor of a new rule.

import { useState } from 'react';
import { Button, Modal, Panel } from '../../components/ui';
import { RULE_TEMPLATES, type RuleTemplate } from './ruleTemplates';
import './ruleEditor.css';

export function RuleTemplatePicker({
  activeId,
  edited,
  onPick,
}: {
  /** Template the editor content currently comes from (null when it was drafted from an event or typed). */
  activeId: string | null;
  /** The user changed the content: replacing it needs a confirmation. */
  edited: boolean;
  onPick: (t: RuleTemplate) => void;
}) {
  const [pending, setPending] = useState<RuleTemplate | null>(null);
  return (
    <Panel title="Start from a template">
      <p className="muted small" style={{ marginTop: 0 }}>
        Pick the kind of rule you want; the editor is filled with a working example, including tests. Change the names and values, then press Validate.
      </p>
      <div className="rule-templates" role="group" aria-label="Rule templates">
        {RULE_TEMPLATES.map((t) => (
          <button
            key={t.id}
            type="button"
            className="rule-template"
            aria-pressed={t.id === activeId}
            onClick={() => (edited && t.id !== activeId ? setPending(t) : onPick(t))}
          >
            <span className="rule-template-name">{t.name}</span>
            <span className="rule-template-when">{t.when}</span>
          </button>
        ))}
      </div>
      <Modal
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title="Replace the editor content?"
        description="You changed the rule in the editor. Choosing a template replaces it."
        footer={
          <>
            <Button onClick={() => setPending(null)}>Keep my rule</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (pending) onPick(pending);
                setPending(null);
              }}
            >
              Replace with template
            </Button>
          </>
        }
      >
        {pending ? (
          <p style={{ margin: 0 }}>
            The template <strong>{pending.name}</strong> will overwrite what is in the editor now.
          </p>
        ) : null}
      </Modal>
    </Panel>
  );
}
