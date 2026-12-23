import { useApiQuery } from '../../api/hooks';
import type { RemediationSettings } from '../../api/types';

/** `GET /remediation/settings` — readable with remediation:read (all roles). */
export function useRemediationSettings() {
  return useApiQuery<RemediationSettings>('/remediation/settings', undefined, { staleTime: 60_000 });
}
