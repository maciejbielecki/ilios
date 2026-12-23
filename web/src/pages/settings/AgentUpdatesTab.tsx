import { useState } from 'react';
import { Trash2, Upload } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { AgentUpdate, ListResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton, CopyButton, Field, InlineError, Input, Modal, Panel, Select, Textarea } from '../../components/ui';
import { formatBytes } from '../../lib/format';
import { UpdateProgressPanel } from './UpdateProgressPanel';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

function UploadDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [f, setF] = useState({ version: '', os: 'linux', arch: 'x86_64', package: 'deb', release_notes: '' });
  const [file, setFile] = useState<File | null>(null);
  const up = useApiMutation(
    () => {
      const fd = new FormData();
      fd.set('version', f.version.trim());
      fd.set('os', f.os);
      fd.set('arch', f.arch.trim());
      fd.set('package', f.package);
      if (f.release_notes) fd.set('release_notes', f.release_notes);
      if (file) fd.set('file', file, file.name);
      return api.upload<AgentUpdate>('/agent-updates', fd);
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
      description={t('The server computes the SHA-256 and signs the package with its update-signing key; agents verify both before installing. Once uploaded, the build is offered to every matching agent at once.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" icon={<Upload size={14} />} loading={up.isPending} disabled={!file || !f.version.trim() || !f.arch.trim()} onClick={() => up.mutate()}>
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
  const q = useApiQuery<ListResponse<AgentUpdate>>('/agent-updates', { limit: 200 });
  const [uploading, setUploading] = useState(false);
  const del = useApiMutation((id: string) => api.del(`/agent-updates/${id}`), {
    invalidate: ['/agent-updates'],
    onSuccess: () => toast.success(t('Agent build removed')),
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const columns: Column<AgentUpdate>[] = [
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
    { id: 'os', header: 'OS', width: 100, cell: (u) => <OsBadge os={u.os} /> },
    { id: 'arch', header: t('Arch'), width: 90, cell: (u) => <span className="mono">{u.arch}</span> },
    { id: 'pkg', header: t('Package'), width: 80, cell: (u) => u.package },
    { id: 'file', header: t('File'), hideBelow: 'md', cell: (u) => <span className="mono small truncate">{u.file_name}</span> },
    { id: 'size', header: t('Size'), width: 90, align: 'right', cell: (u) => <span className="mono">{formatBytes(u.size_bytes)}</span> },
    {
      id: 'sha',
      header: 'SHA-256',
      hideBelow: 'sm',
      cell: (u) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 4 }}>
          <span className="mono small" title={u.sha256}>{u.sha256?.slice(0, 16)}…</span>
          {u.sha256 ? <CopyButton value={u.sha256} label={t('Copy SHA-256')} /> : null}
        </span>
      ),
    },
    { id: 'enabled', header: t('Offered'), width: 80, cell: (u) => <BoolBadge value={u.enabled} /> },
    { id: 'pub', header: t('Published'), width: 100, sortValue: (u) => u.published_at, cell: (u) => <Time value={u.published_at} /> },
    {
      id: 'del',
      header: '',
      width: 90,
      cell: (u) =>
        canWrite ? (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title={t('Remove agent build')} message={t('Remove {fileName}? Agents will no longer be offered this build.', { fileName: u.file_name })} confirmLabel={t('Remove')} onConfirm={() => del.mutateAsync(u.id)}>
            {t('Remove')}
          </ConfirmButton>
        ) : null,
    },
  ];
  return (
    <div className="stack">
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
          {t('A published build is offered to every agent of the matching system type at its next check-in. A build cannot be paused: remove it to stop the offer.')}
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
      </Panel>
    </div>
  );
}
