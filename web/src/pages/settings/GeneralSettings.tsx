import { useEffect, useState } from 'react';
import { RotateCcw, Save } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { SettingEntry, SettingsResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Input, Panel, SearchInput, Switch, Textarea, Toolbar } from '../../components/ui';

type ValueKind = 'boolean' | 'number' | 'string' | 'json';

function kindOf(entry: SettingEntry): ValueKind {
  const probe = entry.value ?? entry.default;
  if (typeof probe === 'boolean') return 'boolean';
  if (typeof probe === 'number') return 'number';
  if (typeof probe === 'string') return 'string';
  return 'json';
}

function show(v: unknown): string {
  if (v === undefined) return '—';
  return typeof v === 'string' ? v : JSON.stringify(v);
}

function SettingRow({ name, entry, canWrite }: { name: string; entry: SettingEntry; canWrite: boolean }) {
  const toast = useToast();
  const kind = kindOf(entry);
  const initialText = kind === 'json' ? JSON.stringify(entry.value ?? null, null, 2) : entry.value === undefined || entry.value === null ? '' : String(entry.value);
  const [text, setText] = useState(initialText);
  const [bool, setBool] = useState(entry.value === true);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    setText(initialText);
    setBool(entry.value === true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [JSON.stringify(entry.value)]);

  const put = useApiMutation((value: unknown) => api.put(`/settings/${encodeURIComponent(name)}`, { value }), {
    invalidate: ['/settings'],
    onSuccess: () => toast.success(`Setting ${name} saved`),
    onError: (e) => toast.error(`Could not save ${name}`, errorMessage(e)),
  });

  function parse(): { ok: true; value: unknown } | { ok: false } {
    if (kind === 'boolean') return { ok: true, value: bool };
    if (kind === 'number') {
      const n = Number(text);
      if (text.trim() === '' || Number.isNaN(n)) {
        setErr('Enter a number.');
        return { ok: false };
      }
      return { ok: true, value: n };
    }
    if (kind === 'string') return { ok: true, value: text };
    try {
      return { ok: true, value: JSON.parse(text) as unknown };
    } catch {
      setErr('Not valid JSON.');
      return { ok: false };
    }
  }

  const changed = kind === 'boolean' ? bool !== (entry.value === true) : text !== initialText;
  const isDefault = JSON.stringify(entry.value) === JSON.stringify(entry.default);

  return (
    <div className="kv-row" style={{ gridTemplateColumns: 'minmax(180px, 32%) minmax(0, 1fr)', alignItems: 'start', padding: '10px 0' }}>
      <div>
        <div className="mono">{name}</div>
        {entry.description ? <div className="field-hint">{entry.description}</div> : null}
        <div className="field-hint">
          Default: <span className="mono">{show(entry.default)}</span> {isDefault ? <Badge tone="muted">default</Badge> : <Badge tone="accent">changed</Badge>}
        </div>
      </div>
      <div className="stack-sm">
        {kind === 'boolean' ? (
          <Switch checked={bool} disabled={!canWrite} onChange={setBool} label={bool ? 'Enabled' : 'Disabled'} />
        ) : kind === 'json' ? (
          <Textarea mono rows={Math.min(10, Math.max(2, text.split('\n').length))} aria-label={name} value={text} readOnly={!canWrite} onChange={(e) => { setText(e.target.value); setErr(null); }} />
        ) : (
          <Input mono={kind === 'number'} aria-label={name} inputMode={kind === 'number' ? 'decimal' : undefined} value={text} readOnly={!canWrite} onChange={(e) => { setText(e.target.value); setErr(null); }} />
        )}
        {err ? <div className="field-error">{err}</div> : null}
        {canWrite ? (
          <div className="row">
            <Button
              size="sm"
              variant="primary"
              icon={<Save size={13} />}
              disabled={!changed}
              loading={put.isPending}
              onClick={() => {
                const p = parse();
                if (p.ok) put.mutate(p.value);
              }}
            >
              Save
            </Button>
            <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} disabled={isDefault || put.isPending} onClick={() => put.mutate(entry.default)}>
              Reset to default
            </Button>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function GeneralSettings() {
  const { can } = useAuth();
  const q = useApiQuery<SettingsResponse>('/settings');
  const [filter, setFilter] = useState('');
  return (
    <Panel title="General settings">
      <Toolbar>
        <SearchInput value={filter} onChange={setFilter} placeholder="Filter settings…" />
      </Toolbar>
      <QueryState query={q} isEmpty={(d) => Object.keys(d ?? {}).length === 0} empty={<p className="muted">The server reports no settings.</p>}>
        {(d) => (
          <div>
            {Object.entries(d)
              .filter(([k, e]) => !filter || k.toLowerCase().includes(filter.toLowerCase()) || (e.description ?? '').toLowerCase().includes(filter.toLowerCase()))
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, e]) => (
                <SettingRow key={k} name={k} entry={e} canWrite={can('settings:write')} />
              ))}
          </div>
        )}
      </QueryState>
    </Panel>
  );
}
