// Conditions of a suppression as "field, how, value" instead of dotted paths and globs. The server compares
// case-insensitively; `*` and `?` in a value make a glob (crates/ilios-detect/src/suppress.rs).

import { t } from '../../i18n';

export interface ConditionRow {
  key: string;
  value: string;
}

export interface PickField {
  path: string;
  label: string;
  example: string;
  /** `field` of `GET /events/top` that lists real values of it. */
  top?: string;
}

/** The fields people hide alerts by; any other path needs the expert mode. */
export const PICK_FIELDS: readonly PickField[] = [
  { path: 'process.exe', label: t('Program (full path)'), example: 'C:\\Program Files\\Backup\\backup.exe' },
  { path: 'process.name', label: t('Program (file name)'), example: 'backup.exe', top: 'process_name' },
  { path: 'process.cmdline', label: t('Command line'), example: '--nightly' },
  { path: 'process.parent_name', label: t('Program that started it'), example: 'services.exe' },
  { path: 'actor.user', label: t('User'), example: 'backup', top: 'actor_user' },
  { path: 'file.path', label: t('File or folder'), example: '/var/backups/', top: 'file_path' },
  { path: 'network.dst_ip', label: t('Address it connects to'), example: '10.0.0.5', top: 'dst_ip' },
  { path: 'network.src_ip', label: t('Address the connection comes from'), example: '10.0.0.7', top: 'src_ip' },
  { path: 'network.dst_host', label: t('Server name it connects to'), example: 'updates.example.com' },
  { path: 'auth.user', label: t('Account that signs in'), example: 'svc-backup' },
  { path: 'auth.src_ip', label: t('Address the sign-in comes from'), example: '10.0.0.9' },
  { path: 'service.name', label: t('Service'), example: 'Spooler' },
  { path: 'registry.key', label: t('Registry key'), example: 'HKLM\\Software\\Example' },
  { path: 'detection.host', label: t('Computer name'), example: 'WEB-01', top: 'host' },
];

export const MATCH_MODES = [
  { value: 'is', label: t('is exactly') },
  { value: 'starts', label: t('starts with') },
  { value: 'ends', label: t('ends with') },
  { value: 'contains', label: t('contains') },
] as const;
export type MatchMode = (typeof MATCH_MODES)[number]['value'];

export function toPattern(mode: MatchMode, text: string): string {
  if (!text) return '';
  if (mode === 'starts') return `${text}*`;
  if (mode === 'ends') return `*${text}`;
  return mode === 'contains' ? `*${text}*` : text;
}

/** The mode and text a stored value stands for, or null when only the pattern itself says it (`a*b`, `?`). */
export function fromPattern(value: string): { mode: MatchMode; text: string } | null {
  const starts = value.startsWith('*');
  const ends = value.length > 1 && value.endsWith('*');
  const text = value.slice(starts ? 1 : 0, ends ? -1 : undefined);
  if (/[*?]/.test(text) || (text === '' && value !== '')) return null;
  return { mode: starts && ends ? 'contains' : starts ? 'ends' : ends ? 'starts' : 'is', text };
}

/** The field that stands in more than one line. The server keeps one value per field, so one line would be lost. */
export function repeatedField(rows: readonly ConditionRow[]): string | null {
  const keys = rows.map((c) => c.key.trim()).filter(Boolean);
  return keys.find((k, i) => keys.indexOf(k) !== i) ?? null;
}

/** Whether the simple form can show a condition without losing anything. */
export function isSimple(c: ConditionRow): boolean {
  return PICK_FIELDS.some((f) => f.path === c.key) && fromPattern(c.value) !== null;
}
