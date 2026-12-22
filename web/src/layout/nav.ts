import { BookCheck, Bell, Bot, Boxes, FileText, Gauge, Puzzle, ScrollText, Server, Settings, ShieldAlert, ShieldCheck, Siren, type LucideIcon } from 'lucide-react';
import type { Permission } from '../api/types';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Shown when the user holds any of these. */
  perms: Permission[];
  /** Extra path prefixes for which the item counts as active. */
  match?: string[];
  badge?: 'approvals';
}

export interface NavGroup {
  /** Null: the everyday pages, without a heading. */
  label: string | null;
  items: NavItem[];
  /** Folded until the user opens it or is on one of its pages. */
  folded?: boolean;
}

export const NAV: NavGroup[] = [
  {
    label: null,
    items: [
      { to: '/', label: 'Overview', icon: Gauge, perms: ['dashboard:read'] },
      // Approvals is the second tab of this page (`IncidentTabs`)
      { to: '/incidents', label: 'Incidents', icon: Siren, perms: ['incidents:read'], match: ['/incidents', '/approvals'], badge: 'approvals' },
      { to: '/systems', label: 'Systems', icon: Boxes, perms: ['systems:read'] },
      { to: '/agents', label: 'Agents', icon: Server, perms: ['agents:read'] },
      {
        to: '/logs',
        label: 'Events',
        icon: ScrollText,
        perms: ['events:read'],
        match: ['/logs', '/processes', '/network', '/files', '/databases', '/applications'],
      },
      { to: '/rules', label: 'Detection Rules', icon: ShieldAlert, perms: ['rules:read'] },
      { to: '/ai', label: 'AI', icon: Bot, perms: ['ai:read'], match: ['/ai', '/ai/providers'] },
      { to: '/notifications', label: 'Notifications', icon: Bell, perms: ['integrations:read'] },
    ],
  },
  {
    label: 'Administration',
    folded: true,
    items: [
      { to: '/settings', label: 'Settings', icon: Settings, perms: ['settings:read', 'users:manage', 'remediation:read', 'agents:read', 'dashboard:read'] },
      { to: '/modules', label: 'Modules', icon: Puzzle, perms: ['modules:read'] },
      { to: '/reports', label: 'Reports', icon: FileText, perms: ['reports:read'] },
      { to: '/audit', label: 'Audit Logs', icon: BookCheck, perms: ['audit:read'] },
    ],
  },
];

export const PROFILE_ICON = ShieldCheck;

/** The in-app "How ILIOS works" page: linked from the top bar, the sidebar footer and the Overview. Open to every signed-in user. */
export const HELP_ROUTE = '/how-it-works';
export const HELP_LABEL = 'How ILIOS works';
