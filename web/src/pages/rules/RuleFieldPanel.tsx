// Collapsible reference next to the rule editor: event fields grouped by
// category and the operators the rule language supports. Click to copy.

import { useToast } from '../../components/Toasts';
import { Disclosure } from '../../components/ui';
import { RULE_FIELD_GROUPS, RULE_OPERATOR_GROUPS } from './ruleFieldReference';
import './ruleEditor.css';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

function CopyRow({ text, help }: { text: string; help: string }) {
  const toast = useToast();
  return (
    <button
      type="button"
      className="rule-ref-row"
      aria-label={t('Copy {text}', { text })}
      title={help}
      onClick={() => {
        const done = () => toast.success(t('Copied'), text);
        const write = navigator.clipboard?.writeText(text);
        if (write) void write.then(done, () => toast.error(t('Could not copy'), t('Select the text and copy it manually.')));
        else toast.error(t('Could not copy'), t('The clipboard is not available in this browser context.'));
      }}
    >
      <code className="rule-ref-token">{text}</code>
      <span className="rule-ref-help">{help}</span>
    </button>
  );
}

export function RuleFieldPanel() {
  return (
    <Disclosure title={t('Fields and operators')} id="rule-field-reference">
      <p className="small muted" style={{ marginTop: 0 }}>
        <T text="Click a field or operator to copy it, then paste it into the rule. A condition is written <code>field|operator: value</code>." tags={{ code: (c) => <code>{c}</code> }} />
      </p>
      <div className="stack-sm">
        {RULE_FIELD_GROUPS.map((g) => (
          <section key={g.title} aria-label={g.title}>
            <h4 className="rule-ref-title">{g.title}</h4>
            {g.fields.map((f) => (
              <CopyRow key={f.path} text={f.path} help={f.help} />
            ))}
          </section>
        ))}
        <h3 className="rule-ref-heading">{t('Operators and modifiers')}</h3>
        {RULE_OPERATOR_GROUPS.map((g) => (
          <section key={g.title} aria-label={g.title}>
            <h4 className="rule-ref-title">{g.title}</h4>
            {g.items.map((o) => (
              <CopyRow key={o.token} text={o.token} help={o.help} />
            ))}
          </section>
        ))}
      </div>
    </Disclosure>
  );
}
