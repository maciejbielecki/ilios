import type { ReactNode } from 'react';
import { Bot } from 'lucide-react';
import { LinkTabs, PageHeader } from '../../components/ui';
import '../../styles/ai.css';
import { t } from '../../i18n';

/** Header shared by both AI pages: one title, the advisory note, an optional lead (the sentence and the guide) and the two sections as tabs. */
export function AiHeader({ actions, lead }: { actions?: ReactNode; lead?: ReactNode }) {
  return (
    <>
      <PageHeader
        title={t('AI')}
        icon={<Bot size={20} />}
        subtitle={t('LLM analysis is advisory: deterministic detection stays authoritative, models have no tools and never change incident status.')}
        actions={actions}
      />
      {lead}
      <LinkTabs
        ariaLabel={t('AI sections')}
        tabs={[
          { to: '/ai', label: t('Analysis settings'), end: true },
          { to: '/ai/providers', label: t('Providers & models') },
        ]}
      />
    </>
  );
}
