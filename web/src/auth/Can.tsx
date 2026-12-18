import type { ReactNode } from 'react';
import { ShieldOff } from 'lucide-react';
import type { Permission } from '../api/types';
import { useAuth } from './AuthContext';

/** Renders children only when the user holds `perm` (or any of `any`). */
export function Can({
  perm,
  any,
  children,
  fallback = null,
}: {
  perm?: Permission;
  any?: readonly Permission[];
  children: ReactNode;
  fallback?: ReactNode;
}) {
  const { can, canAny } = useAuth();
  const ok = (perm ? can(perm) : true) && (any ? canAny(any) : true);
  return <>{ok ? children : fallback}</>;
}

/** Page-level guard: shows an explanation instead of the page when the permission is missing. */
export function RequirePerm({ perm, children }: { perm: Permission | readonly Permission[]; children: ReactNode }) {
  const { can, canAny } = useAuth();
  const ok = Array.isArray(perm) ? canAny(perm) : can(perm as Permission);
  if (ok) return <>{children}</>;
  return (
    <div className="state-panel state-forbidden" role="alert">
      <ShieldOff size={28} aria-hidden />
      <h2>Not permitted</h2>
      <p>
        Your role does not include the <code>{Array.isArray(perm) ? perm.join(' / ') : String(perm)}</code> permission
        required for this page. Ask an administrator if you need access.
      </p>
    </div>
  );
}
