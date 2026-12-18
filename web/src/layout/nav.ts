import {
  Activity,
  AppWindow,
  BookCheck,
  Bot,
  Boxes,
  Cpu,
  Database,
  FileSearch,
  FileText,
  Gauge,
  Network,
  Puzzle,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Webhook,
  type LucideIcon,
} from 'lucide-react';
import type { Permission } from '../api/types';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Shown when the user holds any of these. */
  perms: Permission[];
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: 'Operations',
    items: [
      { to: '/', label: 'Overview', icon: Gauge, perms: ['dashboard:read'] },
      { to: '/incidents', label: 'Incidents', icon: Siren, perms: ['incidents:read'] },
      { to: '/systems', label: 'Systems', icon: Boxes, perms: ['systems:read'] },
      { to: '/agents', label: 'Agents', icon: Server, perms: ['agents:read'] },
    ],
  },
  {
    label: 'Telemetry',
    items: [
      { to: '/network', label: 'Network', icon: Network, perms: ['events:read'] },
      { to: '/processes', label: 'Processes', icon: Cpu, perms: ['events:read'] },
      { to: '/files', label: 'Files', icon: FileSearch, perms: ['events:read'] },
      { to: '/databases', label: 'Databases', icon: Database, perms: ['events:read'] },
      { to: '/applications', label: 'Applications', icon: AppWindow, perms: ['events:read'] },
      { to: '/logs', label: 'Logs', icon: ScrollText, perms: ['events:read'] },
    ],
  },
  {
    label: 'Detection & AI',
    items: [
      { to: '/rules', label: 'Detection Rules', icon: ShieldAlert, perms: ['rules:read'] },
      { to: '/ai', label: 'AI Center', icon: Bot, perms: ['ai:read'] },
      { to: '/ai/providers', label: 'LLM Providers', icon: Activity, perms: ['ai:read'] },
    ],
  },
  {
    label: 'Platform',
    items: [
      { to: '/integrations', label: 'Integrations', icon: Webhook, perms: ['integrations:read'] },
      { to: '/modules', label: 'Modules', icon: Puzzle, perms: ['modules:read'] },
      { to: '/reports', label: 'Reports', icon: FileText, perms: ['reports:read'] },
      { to: '/audit', label: 'Audit Logs', icon: BookCheck, perms: ['audit:read'] },
      { to: '/settings', label: 'Settings', icon: Settings, perms: ['settings:read', 'users:manage', 'remediation:read', 'agents:read'] },
    ],
  },
];

export const PROFILE_ICON = ShieldCheck;
