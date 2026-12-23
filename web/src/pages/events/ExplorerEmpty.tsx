// Empty state of the event explorer: says WHY there is nothing to show.
//  - narrowing filters are set        → "no events match", with "Clear filters"
//  - no filters, collector turned off → names the collector and links to its settings
//  - no filters, lookup impossible    → neutral hint (no modules:read, or the lookup failed)

import { Link } from 'react-router';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { ListResponse, ModuleCatalogEntry, ModuleConfig } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Button } from '../../components/ui';
import { useAppliedProfiles } from '../modules/layers';
import { collectorVerdict, offSentence } from './eventCollectors';
import { rangePhrase, VIEW_WORDS, type ExplorerView } from './eventFields';
import { t } from '../../i18n';

export function ExplorerEmpty({
  view,
  range,
  customFrom,
  filtersActive,
  osOnly,
  onClear,
}: {
  view: ExplorerView;
  range: string;
  customFrom?: string;
  /** True when something narrows the result besides the time range. */
  filtersActive: boolean;
  /** Events were loaded but the OS filter (applied in the browser) removed all of them. */
  osOnly?: boolean;
  onClear: () => void;
}) {
  const when = rangePhrase(range, customFrom);
  if (osOnly) {
    return (
      <div className="events-empty">
        <p className="events-empty-title">{t('No events for this operating system in the loaded pages.')}</p>
        <p className="events-empty-text">{t('Load more events or change the operating system filter.')}</p>
        <Button size="sm" onClick={onClear}>
          {t('Clear filters')}
        </Button>
      </div>
    );
  }
  if (filtersActive) {
    return (
      <div className="events-empty">
        <p className="events-empty-title">{VIEW_WORDS[view].noneMatching(when)}</p>
        <p className="events-empty-text">{t('Widen the time range or remove some filters.')}</p>
        <Button size="sm" onClick={onClear}>
          {t('Clear filters')}
        </Button>
      </div>
    );
  }
  return <CollectorHint view={view} when={when} />;
}

function CollectorHint({ view, when }: { view: ExplorerView; when: string }) {
  const { can } = useAuth();
  const allowed = can('modules:read');
  const catalog = useApiQuery<ListResponse<ModuleCatalogEntry>>(allowed ? '/module-catalog' : null, undefined, { retry: false });
  const configs = useApiQuery<ListResponse<ModuleConfig>>(allowed ? '/module-configs' : null, { limit: 500 }, { retry: false });
  const applied = useAppliedProfiles(allowed);
  const title = VIEW_WORDS[view].noneWhen(when);

  if (allowed && (catalog.isPending || configs.isPending || (!applied.data && !applied.error))) {
    return (
      <div className="events-empty" aria-busy="true">
        <p className="events-empty-title">{title}</p>
        <p className="events-empty-text">{t('Checking whether the collectors are enabled…')}</p>
      </div>
    );
  }

  const failed = !allowed || catalog.isError || configs.isError || !applied.data;
  const verdict = failed ? ({ kind: 'unknown' } as const) : collectorVerdict(view, asItems(catalog.data), asItems(configs.data), applied.data);

  if (verdict.kind === 'off') {
    const first = verdict.collectors[0];
    return (
      <div className="events-empty">
        <p className="events-empty-title">{title}</p>
        <p className="events-empty-text">{offSentence(verdict.collectors)}</p>
        <Link className="btn btn-secondary btn-sm" to={`/modules?module=${encodeURIComponent(first?.id ?? '')}`}>
          {t('Open module settings')}
        </Link>
      </div>
    );
  }
  if (verdict.kind === 'on') {
    return (
      <div className="events-empty">
        <p className="events-empty-title">{title}</p>
        <p className="events-empty-text">
          {t('The collectors for this view are turned on, so nothing has happened in this period. Try a longer time range.')}
        </p>
      </div>
    );
  }
  return (
    <div className="events-empty">
      <p className="events-empty-title">{title}</p>
      <p className="events-empty-text">
        {t('The collector that feeds this view may be turned off, or no agent runs it.')}{allowed ? null : ` ${t('You need the modules:read permission to check.')}`}
      </p>
      {allowed ? (
        <Link className="btn btn-secondary btn-sm" to="/modules">
          {t('Open module settings')}
        </Link>
      ) : null}
    </div>
  );
}
