import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { KeyRound, TriangleAlert } from 'lucide-react';
import { api } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { EnrollmentCreateResponse } from '../../api/types';
import { OsBadge, Time } from '../../components/badges';
import { SystemSelect } from '../../components/filters';
import { CodeBlock } from '../../components/JsonView';
import { useToast } from '../../components/Toasts';
import { Button, CopyButton, Field, InlineError, Input, PageHeader, Panel } from '../../components/ui';
import { EnrollmentTokens } from './EnrollmentTokens';

export default function EnrollmentPage() {
  const [sp] = useSearchParams();
  const toast = useToast();
  const [form, setForm] = useState({ system_id: sp.get('system_id') ?? '', name: '', max_uses: '1', expires_in_hours: '24' });
  const [result, setResult] = useState<EnrollmentCreateResponse | null>(null);

  const create = useApiMutation((body: Record<string, unknown>) => api.post<EnrollmentCreateResponse>('/enrollment-tokens', body), {
    invalidate: ['/enrollment-tokens'],
    onSuccess: (r) => {
      setResult(r);
      toast.success('Enrollment token created');
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    setResult(null);
    create.mutate({
      system_id: form.system_id,
      name: form.name.trim() || undefined,
      max_uses: form.max_uses ? Number(form.max_uses) : undefined,
      expires_in_hours: form.expires_in_hours ? Number(form.expires_in_hours) : undefined,
    });
  }

  return (
    <div className="stack">
      <PageHeader
        icon={<KeyRound size={20} />}
        title="Enroll agents"
        subtitle={
          <>
            Create a one-time enrollment bundle for a system, then run the install command on the host. <Link to="/agents">Back to agents</Link>
          </>
        }
      />
      <div className="split-wide">
        <Panel title="New enrollment token">
          <form className="form-grid" onSubmit={submit}>
            <Field label="System" htmlFor="enr-sys" required className="full" hint="The agent joins this system; it can be moved later.">
              <SystemSelect id="enr-sys" value={form.system_id} onChange={(v) => setForm({ ...form, system_id: v })} required />
            </Field>
            <Field label="Name" htmlFor="enr-name" className="full" hint="Optional label, e.g. the host or batch it is meant for.">
              <Input id="enr-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Maximum uses" htmlFor="enr-uses">
              <Input id="enr-uses" type="number" min={1} mono value={form.max_uses} onChange={(e) => setForm({ ...form, max_uses: e.target.value })} />
            </Field>
            <Field label="Expires in (hours)" htmlFor="enr-exp">
              <Input id="enr-exp" type="number" min={1} mono value={form.expires_in_hours} onChange={(e) => setForm({ ...form, expires_in_hours: e.target.value })} />
            </Field>
            {create.error ? (
              <div className="full">
                <InlineError error={create.error} />
              </div>
            ) : null}
            <div className="form-actions full">
              <Button type="submit" variant="primary" loading={create.isPending} disabled={!form.system_id}>
                Create token
              </Button>
            </div>
          </form>
        </Panel>
        <Panel title="How enrollment works">
          <ol className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.7 }}>
            <li>The bundle contains the server gRPC URL, the pinned CA fingerprint and the token secret.</li>
            <li>The agent verifies the server against the pinned CA, generates its key locally and sends a CSR.</li>
            <li>The server issues a client certificate bound to a new agent id.</li>
          </ol>
        </Panel>
      </div>

      {result ? (
        <Panel title="Enrollment bundle — shown only once">
          <div className="stack">
            <div className="banner banner-warn" role="alert">
              <TriangleAlert size={14} aria-hidden /> Copy the bundle now. The server stores only a hash; it cannot be displayed again.
              {result.record?.expires_at ? (
                <>
                  {' '}Expires <Time value={result.record.expires_at} />, {result.record.max_uses} use(s).
                </>
              ) : null}
            </div>
            <div className="row" style={{ alignItems: 'flex-start', flexWrap: 'nowrap' }}>
              <div className="secret-box grow">{result.bundle}</div>
              <CopyButton value={result.bundle} label="Copy bundle" />
            </div>
            {result.install?.windows ? (
              <div className="stack-sm">
                <div className="row">
                  <OsBadge os="windows" /> <span className="muted small">On the Windows host, in an elevated PowerShell. The first lines say what to run when the agent is not installed yet:</span>
                </div>
                <CodeBlock copy>{result.install.windows}</CodeBlock>
              </div>
            ) : null}
            {result.install?.linux ? (
              <div className="stack-sm">
                <div className="row">
                  <OsBadge os="linux" /> <span className="muted small">Run as root on the Linux host:</span>
                </div>
                <CodeBlock copy>{result.install.linux}</CodeBlock>
              </div>
            ) : null}
          </div>
        </Panel>
      ) : null}

      <Panel title="Enrollment tokens" flush>
        <EnrollmentTokens />
      </Panel>
    </div>
  );
}
