import { useMemo, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { DetectionRuleSummary, ListResponse, Suppression } from '../../api/types';
import { Time } from '../../components/badges';
import { useAuth } from '../../auth/AuthContext';
import { DataTable, type Column } from '../../components/DataTable';
import { CappedCell } from './CappedCell';
import { AgentSelect, SystemSelect, useAgents, useSystems } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { AgentRef, SystemRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, IconButton, InlineError, Input, Modal, Panel, Select, Switch } from '../../components/ui';
import { formatNumber, isoToLocalInput, localInputToIso } from '../../lib/format';

interface FormState {
  name: string;
  reason: string;
  enabled: boolean;
  rule_id: string;
  system_id: string;
  agent_id: string;
  conditions: { key: string; value: string }[];
  expires_at: string;
}

function toForm(s?: Suppression): FormState {
  return {
    name: s?.name ?? '',
    reason: s?.reason ?? '',
    enabled: s?.enabled ?? true,
    rule_id: s?.rule_id ?? '',
    system_id: s?.system_id ?? '',
    agent_id: s?.agent_id ?? '',
    conditions: Object.entries(s?.conditions ?? {}).map(([key, value]) => ({ key, value: String(value) })),
    expires_at: isoToLocalInput(s?.expires_at),
  };
}

/** Body for POST and PATCH (`null` clears rule/system/agent/expiry on PATCH). */
export function suppressionBody(f: FormState) {
  const conditions: Record<string, string> = {};
  for (const c of f.conditions) if (c.key.trim()) conditions[c.key.trim()] = c.value;
  return {
    name: f.name.trim(),
    reason: f.reason,
    enabled: f.enabled,
    rule_id: f.rule_id || null,
    system_id: f.system_id || null,
    agent_id: f.agent_id || null,
    conditions,
    expires_at: localInputToIso(f.expires_at) ?? null,
  };
}

function SuppressionDialog({ open, onOpenChange, initial }: { open: boolean; onOpenChange: (o: boolean) => void; initial?: Suppression }) {
  const toast = useToast();
  const [f, setF] = useState<FormState>(() => toForm(initial));
  const rules = useApiQuery<ListResponse<DetectionRuleSummary>>(open ? '/rules' : null, { limit: 500 });
  const save = useApiMutation(
    (body: ReturnType<typeof suppressionBody>) =>
      initial ? api.patch<Suppression>(`/suppressions/${initial.id}`, body) : api.post<Suppression>('/suppressions', body),
    {
      invalidate: ['/suppressions', '/pipeline'],
      onSuccess: () => {
        toast.success(initial ? 'Suppression updated' : 'Suppression created');
        onOpenChange(false);
      },
    },
  );
  const fe = save.error?.fieldErrors() ?? {};
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={initial ? `Edit suppression · ${initial.name}` : 'New suppression'}
      description="Matching detections are still recorded (marked suppressed), but they do not open or update incidents and do not notify."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={save.isPending} disabled={!f.name.trim()} onClick={() => save.mutate(suppressionBody(f))}>
            Save
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Name" required htmlFor="sup-name" error={fe.name}>
          <Input id="sup-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
        </Field>
        <Field label="Expires" htmlFor="sup-exp" hint="Empty = never expires (local time)." error={fe.expires_at}>
          <Input id="sup-exp" type="datetime-local" value={f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} />
        </Field>
        <Field label="Reason" className="full" htmlFor="sup-reason" error={fe.reason}>
          <Input id="sup-reason" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} />
        </Field>
        <Field label="Rule" htmlFor="sup-rule" hint="Empty = any rule." error={fe.rule_id}>
          <Select
            id="sup-rule"
            value={f.rule_id}
            onChange={(e) => setF({ ...f, rule_id: e.target.value })}
            placeholder="Any rule"
            options={asItems(rules.data).map((r) => ({ value: r.id, label: `${r.name} (${r.id})` }))}
          />
        </Field>
        <Field label="System" htmlFor="sup-sys" hint="Empty = any system." error={fe.system_id}>
          <SystemSelect id="sup-sys" value={f.system_id} onChange={(v) => setF({ ...f, system_id: v, agent_id: '' })} allLabel="Any system" />
        </Field>
        <Field label="Agent" htmlFor="sup-agent" hint="Empty = any agent." error={fe.agent_id}>
          <AgentSelect id="sup-agent" value={f.agent_id} systemId={f.system_id || undefined} onChange={(v) => setF({ ...f, agent_id: v })} allLabel="Any agent" />
        </Field>
        <div className="field">
          <Switch checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label="Enabled" />
        </div>
        <fieldset className="schema-group full">
          <legend>Field conditions</legend>
          <p className="field-hint">
            Dotted event field path (e.g. <code>process.name</code>) or a detection field with the <code>detection.</code> prefix (e.g.{' '}
            <code>detection.host</code>). Values compare case-insensitively; <code>*</code> and <code>?</code> make a glob. All conditions must hold for the same
            event. A suppression needs a rule, system, agent or at least one condition.
          </p>
          {f.conditions.map((c, i) => (
            <div className="row" key={i} style={{ flexWrap: 'nowrap' }}>
              <Input
                mono
                aria-label={`Condition ${i + 1} field`}
                placeholder="process.name"
                value={c.key}
                onChange={(e) => setF({ ...f, conditions: f.conditions.map((x, j) => (j === i ? { ...x, key: e.target.value } : x)) })}
              />
              <Input
                mono
                aria-label={`Condition ${i + 1} value`}
                placeholder="backup*.exe"
                value={c.value}
                onChange={(e) => setF({ ...f, conditions: f.conditions.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)) })}
              />
              <IconButton label="Remove condition" onClick={() => setF({ ...f, conditions: f.conditions.filter((_, j) => j !== i) })}>
                <Trash2 size={14} />
              </IconButton>
            </div>
          ))}
          <div>
            <Button size="sm" icon={<Plus size={13} />} onClick={() => setF({ ...f, conditions: [...f.conditions, { key: '', value: '' }] })}>
              Add condition
            </Button>
          </div>
          {fe.conditions ? (
            <div className="field-error" role="alert">
              {fe.conditions}
            </div>
          ) : null}
        </fieldset>
      </div>
      {save.error && Object.keys(fe).length === 0 ? <InlineError error={save.error} /> : null}
    </Modal>
  );
}

export function SuppressionsPanel() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('rules:write');
  const q = useApiQuery<ListResponse<Suppression>>('/suppressions', { limit: 500 });
  const { agents } = useAgents();
  const { systems } = useSystems();
  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);
  const systemName = useMemo(() => new Map(systems.map((s) => [s.id, s.name])), [systems]);
  const [edit, setEdit] = useState<Suppression | null>(null);
  const [creating, setCreating] = useState(false);
  const patch = useApiMutation(({ id, body }: { id: string; body: { enabled: boolean } }) => api.patch<Suppression>(`/suppressions/${id}`, body), {
    invalidate: ['/suppressions', '/pipeline'],
    onError: (e) => toast.error('Update failed', errorMessage(e)),
  });
  const del = useApiMutation((id: string) => api.del(`/suppressions/${id}`), {
    invalidate: ['/suppressions', '/pipeline'],
    onSuccess: () => toast.success('Suppression deleted'),
    onError: (e) => toast.error('Delete failed', errorMessage(e)),
  });

  // Width budget (content 987px @1280, 1147px @1440, 1307px @1600; cell padding included):
  //   Rule 150, Conditions 180, Expires 110, Hits 70, Enabled 80, actions 100 = 690 → Name (cell-grow) 297 @1280.
  //   From 1440px (lg): System 140 → Name 317. From 1600px (xl): Agent 210 + Last hit 90 → Name 177 @1600.
  const columns: Column<Suppression>[] = [
    {
      id: 'name',
      header: 'Name',
      className: 'cell-grow',
      sortValue: (s) => s.name,
      cell: (s) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate" title={s.name}>{s.name}</div>
          {s.reason ? <div className="small muted truncate" title={s.reason}>{s.reason}</div> : null}
        </div>
      ),
    },
    { id: 'rule', header: 'Rule', width: 150, nowrap: true, cell: (s) => (s.rule_id ? <CappedCell mono max={130}><span className="small">{s.rule_id}</span></CappedCell> : <span className="muted">Any</span>) },
    {
      id: 'system',
      header: 'System',
      width: 140,
      nowrap: true,
      hideBelow: 'lg',
      cell: (s) => (s.system_id ? <CappedCell max={120}><SystemRef id={s.system_id} name={systemName.get(s.system_id)} /></CappedCell> : <span className="muted">Any</span>),
    },
    {
      id: 'agent',
      header: 'Agent',
      width: 210,
      nowrap: true,
      hideBelow: 'xl',
      cell: (s) => {
        if (!s.agent_id) return <span className="muted">Any</span>;
        const a = agentById.get(s.agent_id);
        return <CappedCell max={190}><AgentRef id={s.agent_id} name={a?.name || a?.hostname} os={a?.os_family ?? null} /></CappedCell>;
      },
    },
    {
      id: 'cond',
      header: 'Conditions',
      width: 180,
      nowrap: true,
      hideBelow: 'sm',
      cell: (s) => {
        const e = Object.entries(s.conditions ?? {});
        return e.length ? (
          <CappedCell mono max={160}>
            <span className="small">{e.map(([k, v]) => `${k}=${String(v)}`).join(', ')}</span>
          </CappedCell>
        ) : (
          <span className="muted">—</span>
        );
      },
    },
    {
      id: 'expires',
      header: 'Expires',
      width: 110,
      nowrap: true,
      sortValue: (s) => s.expires_at ?? '',
      cell: (s) =>
        s.expired ? (
          <Badge tone="muted" title={s.expires_at ?? undefined}>
            Expired
          </Badge>
        ) : s.expires_at ? (
          <Time value={s.expires_at} />
        ) : (
          <span className="muted">Never</span>
        ),
    },
    { id: 'hits', header: 'Hits', align: 'right', width: 70, nowrap: true, sortValue: (s) => s.hit_count, cell: (s) => <span className="mono">{formatNumber(s.hit_count)}</span> },
    { id: 'last', header: 'Last hit', width: 90, nowrap: true, hideBelow: 'xl', sortValue: (s) => s.last_hit_at ?? '', cell: (s) => <Time value={s.last_hit_at} /> },
    {
      id: 'enabled',
      header: 'Enabled',
      width: 80,
      nowrap: true,
      cell: (s) => (
        <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <Switch
            checked={s.enabled}
            disabled={!canWrite || patch.isPending}
            label={<span className="sr-only">Enable {s.name}</span>}
            onChange={(v) => patch.mutate({ id: s.id, body: { enabled: v } })}
          />
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      width: 100,
      nowrap: true,
      cell: (s) =>
        canWrite ? (
          <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={13} />}
              title="Delete suppression"
              message={`Delete suppression "${s.name}"? Matching detections will open incidents again.`}
              confirmLabel="Delete"
              onConfirm={() => del.mutateAsync(s.id)}
            >
              Delete
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];

  return (
    <Panel
      flush
      title="Suppressions"
      actions={
        canWrite ? (
          <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setCreating(true)}>
            New suppression
          </Button>
        ) : null
      }
    >
      <QueryState query={q}>
        {(d) => (
          <DataTable
            columns={columns}
            rows={asItems(d)}
            rowKey={(s) => s.id}
            onRowClick={canWrite ? (s) => setEdit(s) : undefined}
            empty="No suppressions defined."
          />
        )}
      </QueryState>
      {creating ? <SuppressionDialog open onOpenChange={setCreating} /> : null}
      {edit ? <SuppressionDialog key={edit.id} open initial={edit} onOpenChange={(o) => !o && setEdit(null)} /> : null}
    </Panel>
  );
}
