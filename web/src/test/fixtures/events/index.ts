// Events and module payloads for the tests of the event explorer, drawer and
// the "rule from event" flow (shapes of GET /events/{id}, /module-catalog,
// /module-configs and /events/top).

import type { IliosEvent, ListResponse, ModuleCatalogEntry, ModuleConfig, TopValue } from '../../../api/types';
import eventFile from './event-file.json';
import eventMinimal from './event-minimal.json';
import eventProcess from './event-process.json';
import moduleCatalog from './module-catalog.json';
import moduleConfigsDatabaseOff from './module-configs-database-off.json';
import topActions from './top-actions.json';

function typed<T>(v: unknown): T {
  return v as T;
}

export const fx = {
  eventProcess: typed<IliosEvent>(eventProcess),
  eventFile: typed<IliosEvent>(eventFile),
  eventMinimal: typed<IliosEvent>(eventMinimal),
  moduleCatalog: typed<ListResponse<ModuleCatalogEntry>>(moduleCatalog),
  moduleConfigsDatabaseOff: typed<ListResponse<ModuleConfig>>(moduleConfigsDatabaseOff),
  topActions: typed<TopValue[]>(topActions),
  emptyEvents: { items: [], next_cursor: null, from: '2026-12-16T10:00:00Z', to: '2026-12-17T10:00:00Z' },
  emptyHistogram: { buckets: [], series: [], bucket_secs: 3600, from: '2026-12-16T10:00:00Z', to: '2026-12-17T10:00:00Z' },
};
