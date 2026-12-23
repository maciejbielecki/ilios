import { useState } from 'react';
import { ListOrdered, Trash2, Upload } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { StagedAgentUpdate } from '../../api/operations';
import type { ListResponse, SettingsResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, Time } from '../../components/badges';
import { ChoiceCards } from '../../components/ChoiceCards';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, CopyButton, Field, InlineError, Input, Modal, Panel, Select, Textarea } from '../../components/ui';
import { formatBytes } from '../../lib/format';
import { RolloutPanel, StartRolloutDialog } from './RolloutPanel';
import { RolloutPlanFields } from './RolloutPlanFields';
import { isOpen, newPlan, offerWord, planOf } from './rolloutText';
import { UpdateProgressPanel } from './UpdateProgressPanel';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

type Mode = 'staged' | 'all_at_once';

function UploadDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [f, setF] = useState({ version: '', os: 'linux', arch: 'x86_64', package: 'deb', release_notes: '' });
  const [file, setFile] = useState<File | null>(null);
  const { can } = useAuth();
  const settings = useApiQuery<SettingsResponse>(can('settings:read') ? '/settings' : null, undefined, { staleTime: 60_000 });
  const [chosen, setChosen] = useState<Mode | null>(null);
  const mode: Mode = chosen ?? (settings.data?.['agents.update_rollout']?.value === 'staged' ? 'staged' : 'all_at_once');
  const [planForm, setPlanForm] = useState(newPlan);
  const { plan, errors: planErrors } = planOf(planForm);
  const planReady = mode !== 'staged' || Object.keys(planErrors).length === 0;
  const up = useApiMutation(
    () => {
      const fd = new FormData();
      fd.set('version', f.version.trim());
      fd.set('os', f.os);
      fd.set('arch', f.arch.trim());
      fd.set('package', f.package);
      if (f.release_notes) fd.set('release_notes', f.release_notes);
      fd.set('rollout', mode === 'staged' ? JSON.stringify(plan) : mode);
      if (file) fd.set('file', file, file.name);
      return api.upload<StagedAgentUpdate>('/agent-updates', fd);
    },
    {
      invalidate: ['/agent-updates'],
      onSuccess: (r) => {
        // stays on screen: agents may already be installing it
        if (r?.warning) return;
        toast.success(t('Agent build published'), t('The server hashed and signed the package.'));
        onOpenChange(false);
      },
    },
  );
  const fe = up.error?.fieldErrors() ?? {};
  if (up.data?.warning) {
    return (
      <Modal open={open} onOpenChange={onOpenChange} title={t('Published, but check the version')} footer={<Button onClick={() => onOpenChange(false)}>{t('Close')}</Button>}>
        <div className="banner banner-warn" role="alert">
          {t('The server could not read the version from this file. Make sure that it really is version {version}. If it is not, remove the build from the list now, because computers install it soon.', { version: up.data.version })}
        </div>
      </Modal>
    );
  }
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={t('Publish agent build')}
      description={t('The server computes the SHA-256 and signs the package with its update-signing key; agents verify both before installing.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" icon={<Upload size={14} />} loading={up.isPending} disabled={!file || !f.version.trim() || !f.arch.trim() || !planReady} onClick={() => up.mutate()}>
            {t('Upload')}
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label={t('Version')} htmlFor="au-ver" required hint={t("Letters, digits, '.', '-', '+'.")} error={fe.version}>
          <Input id="au-ver" mono placeholder="0.2.0" value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} />
        </Field>
        <Field label={t('Operating system')} htmlFor="au-os" required>
          <Select
            id="au-os"
            value={f.os}
            onChange={(e) => setF({ ...f, os: e.target.value, package: e.target.value === 'windows' ? 'msi' : 'deb' })}
            options={[
              { value: 'windows', label: 'Windows' },
              { value: 'linux', label: 'Linux' },
            ]}
          />
        </Field>
        <Field label={t('Architecture')} htmlFor="au-arch" required hint={t('Lowercase as reported by agents, e.g. x86_64, aarch64.')} error={fe.arch}>
          <Input id="au-arch" mono value={f.arch} onChange={(e) => setF({ ...f, arch: e.target.value })} />
        </Field>
        <Field label={t('Package')} htmlFor="au-pkg" required error={fe.package}>
          <Select id="au-pkg" value={f.package} onChange={(e) => setF({ ...f, package: e.target.value })} options={['msi', 'deb', 'rpm', 'binary']} />
        </Field>
        <Field label={t('File')} htmlFor="au-file" required className="full" error={fe.file}>
          <input id="au-file" type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </Field>
        <Field label={t('Release notes')} htmlFor="au-notes" className="full" error={fe.release_notes}>
          <Textarea id="au-notes" value={f.release_notes} maxLength={10000} onChange={(e) => setF({ ...f, release_notes: e.target.value })} />
        </Field>
        <div className="full stack-sm">
          <ChoiceCards
            legend={t('Who gets it')}
            name="au-rollout"
            value={mode}
            onChange={setChosen}
            options={[
              { value: 'staged', label: t('In stages'), hint: t('A few computers first, then more. It stops by itself when something goes wrong. Recommended.') },
              { value: 'all_at_once', label: t('Everybody at once'), hint: t('Every matching computer is offered the build as soon as it is uploaded.') },
            ]}
          />
          {mode === 'staged' ? <RolloutPlanFields value={planForm} onChange={setPlanForm} os={f.os} arch={f.arch.trim()} errors={{ ...fe, ...planErrors }} /> : null}
        </div>
      </div>
      {up.error && Object.keys(fe).length === 0 ? <InlineError error={up.error} /> : null}
    </Modal>
  );
}

export function AgentUpdatesTab() {
  const { can } = useAuth();
  const toast = useToast();
  // upload/delete: updates:manage (admin only); listing: agents:read
  const canWrite = can('updates:manage');
  const q = useApiQuery<ListResponse<StagedAgentUpdate>>('/agent-updates', { limit: 200 }, { refetchInterval: (query) => (asItems(query.state.data).some((u) => isOpen(u.rollout)) ? 30_000 : false) });
  const [uploading, setUploading] = useState(false);
  const [starting, setStarting] = useState<StagedAgentUpdate | null>(null);
  const del = useApiMutation((id: string) => api.del(`/agent-updates/${id}`), {
    invalidate: ['/agent-updates'],
    onSuccess: () => toast.success(t('Agent build removed')),
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const columns: Column<StagedAgentUpdate>[] = [
    {
      id: 'ver',
      header: t('Version'),
      sortValue: (u) => u.version,
      cell: (u) => (
        <div style={{ minWidth: 0 }}>
          <span className="mono">{u.version}</span>
          {u.release_notes ? (
            <div className="small muted truncate" title={u.release_notes}>
              {u.release_notes}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      id: 'os',
      header: 'OS',
      width: 120,
      cell: (u) => (
        <div>
          <OsBadge os={u.os} />
          <div className="small muted mono">
            {u.arch}, {u.package}
          </div>
        </div>
      ),
    },
    {
      id: 'file',
      header: t('File'),
      hideBelow: 'sm',
      cell: (u) => (
        <div style={{ minWidth: 0 }}>
          <span className="mono small truncate">{u.file_name}</span> <span className="small muted">{formatBytes(u.size_bytes)}</span>
          <span className="row" style={{ flexWrap: 'nowrap', gap: 4 }}>
            <span className="small muted nowrap">{t('SHA-256')}</span>
            <span className="mono small" title={u.sha256}>{u.sha256?.slice(0, 16)}…</span>
            {u.sha256 ? <CopyButton value={u.sha256} label={t('Copy SHA-256')} /> : null}
          </span>
        </div>
      ),
    },
    {
      id: 'enabled',
      header: t('Offered'),
      width: 130,
      cell: (u) => {
        const w = offerWord(u.rollout, u.enabled);
        return <Badge tone={w.tone}>{w.word}</Badge>;
      },
    },
    { id: 'pub', header: t('Published'), width: 100, sortValue: (u) => u.published_at, cell: (u) => <Time value={u.published_at} /> },
    {
      id: 'del',
      header: '',
      width: 170,
      cell: (u) =>
        canWrite ? (
          <span className="row" style={{ gap: 4 }}>
          {isOpen(u.rollout) || !u.enabled ? null : (
            <Button size="sm" variant="ghost" icon={<ListOrdered size={13} />} onClick={() => setStarting(u)}>
              {t('Offer in stages')}
            </Button>
          )}
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title={t('Remove agent build')} message={t('Remove {fileName}? Agents will no longer be offered this build.', { fileName: u.file_name })} confirmLabel={t('Remove')} onConfirm={() => del.mutateAsync(u.id)}>
            {t('Remove')}
          </ConfirmButton>
          </span>
        ) : null,
    },
  ];
  return (
    <div className="stack">
      {asItems(q.data).map((u) => (isOpen(u.rollout) ? <RolloutPanel key={u.id} build={{ ...u, rollout: u.rollout }} canWrite={canWrite} /> : null))}
      <UpdateProgressPanel builds={asItems(q.data)} />
      <Panel
        flush
        title={t('Agent updates')}
        actions={
          canWrite ? (
            <Button size="sm" variant="primary" icon={<Upload size={13} />} onClick={() => setUploading(true)}>
              {t('Publish build')}
            </Button>
          ) : null
        }
      >
        <p className="muted small settings-prose" style={{ margin: '10px 14px 0' }}>
          {t('A published build is offered to the matching computers at their next check-in: to all of them at once, or in stages. In stages, a few computers get it first, and ILIOS stops when something goes wrong. Remove a build to stop offering it.')}
        </p>
        <p className="small settings-prose" style={{ margin: '6px 14px 12px' }}>
          <T text="<b>MSI, deb and rpm packages do not install themselves by default.</b> Each computer has to allow it with <span>allow_package_updates = true</span> in the <span2>[update]</span2> section of its agent.toml. Without it, the agent only reports “manual installation required”, and you install the package on that computer yourself." tags={{ b: (c) => <strong>{c}</strong>, span: (c) => <span className="mono">{c}</span>, span2: (c) => <span className="mono">{c}</span> }} />
        </p>
        {canWrite ? null : (
          <p className="small" style={{ margin: '6px 14px 0' }} role="note">
            <T text="Publishing and removing agent updates is reserved for administrators (permission <span>updates:manage</span>)." tags={{ span: (c) => <span className="mono">{c}</span> }} />
          </p>
        )}
        <QueryState query={q}>
          {(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(u) => u.id} defaultSort={{ key: 'pub', dir: 'desc' }} empty={t('No agent builds published.')} />}
        </QueryState>
        {uploading ? <UploadDialog open onOpenChange={setUploading} /> : null}
        {starting ? <StartRolloutDialog build={starting} onClose={() => setStarting(null)} /> : null}
      </Panel>
    </div>
  );
}
