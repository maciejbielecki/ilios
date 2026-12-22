import type { DetectionRuleSummary } from '../../api/types';
import { Badge } from '../../components/ui';
import { t, tc } from '../../i18n';

const SOURCE_LABEL: Record<string, string> = { builtin: tc('rule', 'Built-in'), custom: tc('rule', 'Custom'), plugin: t('Plugin') };

export function SourceBadge({ source }: { source: string }) {
  const tone = source === 'builtin' ? 'info' : source === 'plugin' ? 'accent' : 'neutral';
  return <Badge tone={tone}>{SOURCE_LABEL[source] ?? source}</Badge>;
}

/** "Overridden" (edited built-in) and "Load error" (rejected by the engine) markers. */
export function RuleStateBadges({ rule }: { rule: Pick<DetectionRuleSummary, 'overridden' | 'load_errors'> }) {
  const errs = rule.load_errors ?? [];
  return (
    <>
      {rule.overridden ? (
        <Badge tone="warn" title={t('Built-in rule edited locally; it can be reset to the shipped version.')}>
          {t('Overridden')}
        </Badge>
      ) : null}
      {errs.length ? (
        <Badge tone="bad" title={errs.map((e) => e.message).join('\n')}>
          {t('Load error')}
        </Badge>
      ) : null}
    </>
  );
}
