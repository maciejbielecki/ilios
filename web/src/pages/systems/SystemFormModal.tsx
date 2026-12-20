import { useEffect, useState, type FormEvent } from 'react';
import { api } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { SystemRecord } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Button, Field, InlineError, Input, Modal, Select, Textarea } from '../../components/ui';

export const CRITICALITY_LABEL = ['Minimal', 'Low', 'Medium', 'High', 'Critical'];

export function criticalityLabel(n: number | null | undefined): string {
  return typeof n === 'number' ? `${n} · ${CRITICALITY_LABEL[n] ?? n}` : '—';
}

export const ENVIRONMENTS = ['production', 'staging', 'development', 'lab'];

interface FormState {
  name: string;
  description: string;
  environment: string;
  criticality: string;
  owner: string;
  tags: string;
}

/** Request body for a system that is created with just a name (defaults of the full form). */
export function newSystemBody(name: string, environment = 'production'): Record<string, unknown> {
  return { name: name.trim(), description: '', environment, criticality: 2, owner: '', tags: [] };
}

function toForm(s?: SystemRecord | null): FormState {
  return {
    name: s?.name ?? '',
    description: s?.description ?? '',
    environment: s?.environment ?? 'production',
    criticality: String(s?.criticality ?? 2),
    owner: s?.owner ?? '',
    tags: (s?.tags ?? []).join(', '),
  };
}

/** Create (system = null) or edit a system. */
export function SystemFormModal({
  open,
  onOpenChange,
  system,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  system: SystemRecord | null;
  onSaved?: (s: SystemRecord) => void;
}) {
  const toast = useToast();
  const [form, setForm] = useState<FormState>(toForm(system));
  useEffect(() => {
    if (open) setForm(toForm(system));
  }, [open, system]);

  const save = useApiMutation(
    (body: Record<string, unknown>) =>
      system ? api.patch<SystemRecord>(`/systems/${system.id}`, body) : api.post<SystemRecord>('/systems', body),
    {
      invalidate: ['/systems', '/dashboard'],
      onSuccess: (s) => {
        toast.success(system ? 'System updated' : 'System created', s?.name);
        onOpenChange(false);
        if (s) onSaved?.(s);
      },
    },
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate({
      name: form.name.trim(),
      description: form.description,
      environment: form.environment.trim() || 'production',
      criticality: Number(form.criticality),
      owner: form.owner,
      tags: form.tags.split(',').map((t) => t.trim()).filter(Boolean),
    });
  }

  const envOptions = ENVIRONMENTS.includes(form.environment) ? ENVIRONMENTS : [...ENVIRONMENTS, form.environment];

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={system ? `Edit system ${system.name}` : 'New system'}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" form="system-form" loading={save.isPending} disabled={!form.name.trim()}>
            {system ? 'Save' : 'Create'}
          </Button>
        </>
      }
    >
      <form id="system-form" className="form-grid" onSubmit={submit}>
        <Field label="Name" htmlFor="sys-name" required className="full">
          <Input id="sys-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required autoFocus />
        </Field>
        <Field label="Description" htmlFor="sys-desc" className="full">
          <Textarea id="sys-desc" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
        <Field label="Environment" htmlFor="sys-env">
          <Select id="sys-env" value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })} options={envOptions} />
        </Field>
        <Field label="Criticality" htmlFor="sys-crit">
          <Select
            id="sys-crit"
            value={form.criticality}
            onChange={(e) => setForm({ ...form, criticality: e.target.value })}
            options={CRITICALITY_LABEL.map((l, i) => ({ value: String(i), label: `${i} · ${l}` }))}
          />
        </Field>
        <Field label="Owner" htmlFor="sys-owner">
          <Input id="sys-owner" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />
        </Field>
        <Field label="Tags" htmlFor="sys-tags" hint="Comma-separated.">
          <Input id="sys-tags" mono value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} />
        </Field>
        {save.error ? (
          <div className="full">
            <InlineError error={save.error} />
          </div>
        ) : null}
      </form>
    </Modal>
  );
}
