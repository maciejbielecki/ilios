import type { ReactNode } from 'react';
import { Bot } from 'lucide-react';
import { LinkTabs, PageHeader } from '../../components/ui';
import '../../styles/ai.css';

/** Header shared by both AI pages: one title, the advisory note, an optional lead (the sentence and the guide) and the two sections as tabs. */
export function AiHeader({ actions, lead }: { actions?: ReactNode; lead?: ReactNode }) {
  return (
    <>
      <PageHeader
        title="AI"
        icon={<Bot size={20} />}
        subtitle="LLM analysis is advisory: deterministic detection stays authoritative, models have no tools and never change incident status."
        actions={actions}
      />
      {lead}
      <LinkTabs
        ariaLabel="AI sections"
        tabs={[
          { to: '/ai', label: 'Analysis settings', end: true },
          { to: '/ai/providers', label: 'Providers & models' },
        ]}
      />
    </>
  );
}
