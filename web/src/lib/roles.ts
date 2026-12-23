// Short descriptions of the four roles (crates/ilios-core/src/rbac.rs
// `Role::permissions`, REST.md "Roles and permissions"). The authoritative
// permission set of the signed-in user always comes from `/auth/me`.

import type { Role } from '../api/types';
import { t, tid } from '../i18n';

export const ROLE_DESCRIPTIONS: Record<Role, string> = {
  viewer: t('Read-only access to dashboards, systems, agents, events, incidents, rules, AI results, integrations, modules, reports and remediation.'),
  analyst:
    t('Viewer plus incident work: edit incidents, request AI analyses, write reports, propose remediation actions and record manual task outcomes.'),
  operator:
    t('Analyst plus configuration: systems, agents and enrollment, detection rules, AI providers and routing (not the AI data-egress settings), integrations and modules.'),
  admin:
    t('Everything, including the admin-only permissions: approving remediation, audit log, users, settings, PKI and plugin signers, publishing agent updates (updates:manage) and deciding what may leave the server towards AI providers (ai:egress).'),
};

/** The role as shown: the id in English, a name in Polish. */
export function roleName(role: Role | string | null | undefined): string {
  return role ? tid(`role.${role}`, role) : '—';
}

/** Permissions only the admin role holds; a scoped API token can carry them only for an admin. */
export const ADMIN_ONLY_PERMISSIONS = [
  'updates:manage', 'ai:egress', 'remediation:approve', 'audit:read', 'users:manage', 'settings:read', 'settings:write',
  'pki:manage',
] as const;
