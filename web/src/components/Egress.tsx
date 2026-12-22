// The admin-only `ai:egress` permission (REST.md "Roles and permissions",
// AI section): it guards the provider `trusted_endpoint` override and the
// egress fields of the AI policy (`local_only`, `external.*`, `local.*`).
// A refused change is 403 `forbidden` with `details: {required: "ai:egress",
// fields: [...]}` and nothing is saved.

import { ApiError } from '../api/client';
import { t } from '../i18n';
import { T } from '../i18n/T';

export const EGRESS_PERMISSION = 'ai:egress';

export interface EgressRefusal {
  message: string;
  /** Fields the server named, e.g. `local_only`, `external.allow_ips`, `trusted_endpoint`. */
  fields: string[];
}

/** The 403 an `ai:egress`-guarded change produces, or null for any other error. */
export function egressRefusal(e: unknown): EgressRefusal | null {
  if (!(e instanceof ApiError) || e.status !== 403) return null;
  const d = e.details ?? {};
  if (d.required !== EGRESS_PERMISSION) return null;
  return { message: e.message, fields: Array.isArray(d.fields) ? d.fields.map(String) : [] };
}

export function EgressRefusalBanner({ refusal }: { refusal: EgressRefusal }) {
  return (
    <div className="banner banner-error" role="alert">
      <div>
        <strong>{t('Not saved: this change needs the ai:egress permission (administrators).')}</strong>
        {refusal.fields.length ? (
          <div className="small">
            <T text="Refused fields: {fields}" values={{ fields: <span className="mono">{refusal.fields.join(', ')}</span> }} />
          </div>
        ) : null}
        <div className="small muted">{refusal.message}</div>
      </div>
    </div>
  );
}
