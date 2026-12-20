import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ArrowLeft, CheckCircle2, LoaderCircle, Plus, TriangleAlert } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Agent, EnrollmentCreateResponse, EnrollmentToken, ListResponse, SystemRecord } from '../../api/types';
import { OsBadge, Time } from '../../components/badges';
import { CodeBlock } from '../../components/JsonView';
import { Lifecycle, type LifecycleStep } from '../../components/Lifecycle';
import { useToast } from '../../components/Toasts';
import { Button, CopyButton, Disclosure, Field, InlineError, Input, Page, PageHeader, Panel, Select, Term } from '../../components/ui';
import { PageGuide } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { ENVIRONMENTS, newSystemBody } from '../systems/SystemFormModal';
import { EnrollmentTokens } from './EnrollmentTokens';
import { tokenState, type TokenStateKey } from './tokens';
import '../../styles/agents.css';

const NEW_SYSTEM = '__new__';

/** Agents of `systemId` that enrolled after the install command was created. */
export function connectedAgents(agents: Agent[], since: string | undefined): Agent[] {
  const t = since ? Date.parse(since) : NaN;
  if (Number.isNaN(t)) return [];
  return agents.filter((a) => a.enrolled_at && Date.parse(a.enrolled_at) >= t - 1000);
}

/** Polls the system's agents until one enrolled after the command was created. */
function useConnectedHost(result: EnrollmentCreateResponse | null): Agent | undefined {
  const q = useApiQuery<ListResponse<Agent>>(
    '/agents',
    { system_id: result?.record.system_id, limit: 500 },
    {
      enabled: !!result,
      refetchInterval: (query) => (connectedAgents(asItems(query.state.data), result?.record.created_at).length > 0 ? false : 5000),
      staleTime: 0,
    },
  );
  return result ? connectedAgents(asItems(q.data), result.record.created_at)[0] : undefined;
}

/** "1 day" / "36 hours" for the time between creating the command and its expiry. */
export function validityLabel(createdAt: string | undefined, expiresAt: string): string {
  const start = createdAt ? Date.parse(createdAt) : NaN;
  const end = Date.parse(expiresAt);
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return '';
  const hours = Math.max(1, Math.round((end - start) / 3_600_000));
  if (hours >= 24 && hours % 24 === 0) {
    const d = hours / 24;
    return `${d} ${d === 1 ? 'day' : 'days'}`;
  }
  return `${hours} ${hours === 1 ? 'hour' : 'hours'}`;
}

/**
 * Why the shown command can no longer enroll a host, from the token list; `null` while it still can
 * (or while the list does not know it yet).
 */
export function deadTokenState(tokens: EnrollmentToken[], record: EnrollmentToken, now: number = Date.now()): TokenStateKey | null {
  const listed = tokens.find((t) => t.id === record.id);
  const key = tokenState(listed ?? record, now).key;
  return key === 'active' ? null : key;
}

/**
 * Where the user is in "Add a host", for the stepper above the steps: choose a system, install the agent,
 * enroll it, wait for the host. Step 3 is skipped in words when the one-command install already enrolled.
 */
export function enrollmentSteps(state: { created: boolean; connected: boolean; dead: TokenStateKey | null }): LifecycleStep[] {
  const { created, connected, dead } = state;
  // a command that no longer works puts the user back at the start: exactly one step is current
  const at = connected ? 5 : dead ? 1 : created ? 2 : 1;
  const st = (n: number): LifecycleStep['state'] => (connected ? 'done' : n < at ? 'done' : n === at ? 'current' : 'upcoming');
  const why = dead ? DEAD_REASON[dead] : '';
  return [
    {
      id: 'system',
      label: 'Choose a system',
      state: st(1),
      caption: dead ? 'the last command no longer works' : created ? 'install command created' : 'where the host belongs',
      next: dead ? <>{why} Create another install command to continue.</> : <>Pick the system the host belongs to, then create the install command.</>,
    },
    { id: 'install', label: 'Install the agent', state: st(2), caption: 'on the host', next: <>Run the command shown below on the computer. A one-command install also enrolls it.</> },
    { id: 'enroll', label: 'Enroll it', state: connected ? 'done' : 'upcoming', caption: 'skip if you used one command' },
    { id: 'connect', label: 'Host connects', state: connected ? 'done' : 'upcoming', caption: connected ? 'reporting to this server' : 'appears here by itself' },
  ];
}

/** The lead sentence: what state the enrolment is in and what to do next. */
export function enrollmentSummary(state: { created: boolean; connected: Agent | undefined; dead: TokenStateKey | null; systemName: string }): { tone: 'ok' | 'warn' | 'neutral'; text: string } {
  if (state.connected) return { tone: 'ok', text: `Connected: ${state.connected.name || state.connected.hostname} is reporting to this server.` };
  if (state.dead) return { tone: 'warn', text: `${DEAD_REASON[state.dead]} No host can enroll with it any more; create another command.` };
  if (state.created) return { tone: 'neutral', text: `Waiting for a host to connect${state.systemName ? ` to ${state.systemName}` : ''}: run the commands below on the computer.` };
  return { tone: 'neutral', text: 'No command yet. Choose where the host belongs and create an install command; you run it once on the computer.' };
}

function ValidFor({ record }: { record: EnrollmentToken }) {
  const v = validityLabel(record.created_at, record.expires_at);
  return v ? (
    <>
      Valid for {v} (until <Time value={record.expires_at} absolute />)
    </>
  ) : (
    <>
      Valid until <Time value={record.expires_at} absolute />
    </>
  );
}

const DEAD_REASON: Record<TokenStateKey, string> = {
  active: '',
  revoked: 'This install command was revoked.',
  expired: 'This install command has expired.',
  used: 'This install command has already been used up.',
};

function CommandUnusable({ reason, onAnother }: { reason: TokenStateKey; onAnother: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  // the control that revoked the command is gone and the closed dialog leaves focus on <main>: put it on the way forward
  useEffect(() => {
    const t = window.setTimeout(() => {
      const a = document.activeElement;
      if (!a || a === document.body || a.tagName === 'MAIN' || a.id === 'main') box.current?.querySelector('button')?.focus();
    }, 250);
    return () => window.clearTimeout(t);
  }, []);
  return (
    <div ref={box} className="banner banner-warn enroll-expired" role="status">
      <TriangleAlert size={16} aria-hidden />
      <div className="grow">
        <strong>No longer waiting for a host.</strong>
        <div>{DEAD_REASON[reason]} No host can enroll with it any more.</div>
      </div>
      <Button onClick={onAnother}>Create another command</Button>
    </div>
  );
}

function WaitingForHost({ found }: { found: Agent | undefined }) {
  if (found) {
    return (
      <div className="banner banner-good" role="status">
        <CheckCircle2 size={16} aria-hidden />
        <div>
          <strong>Connected: {found.name || found.hostname}</strong>
          <div>
            The host is reporting to this server. <Link to={`/agents/${found.id}`}>Open {found.name || found.hostname || `agent ${found.id.slice(0, 8)}`}</Link>
          </div>
        </div>
      </div>
    );
  }
  return (
    <div className="banner banner-info enroll-waiting" role="status">
      <LoaderCircle size={16} className="spin" aria-hidden />
      <div>
        <strong>No host has connected yet.</strong>
        <div>This page updates by itself, usually within a minute of enrolling the host.</div>
        <div className="small">
          Nothing happening? On the host run <span className="mono">ilios-agent status</span> to see whether it can reach this server.
        </div>
      </div>
    </div>
  );
}

function StepHead({ n, done, children }: { n: number; done?: boolean; children: string }) {
  return (
    <h2 className={`enroll-step-head${done ? ' enroll-step-done' : ''}`}>
      <span className="enroll-step-num" aria-hidden>{done ? '✓' : n}</span>
      {children}
      {done ? <span className="sr-only"> (done)</span> : null}
    </h2>
  );
}

/** The command lines of the server's `install.*` text without its explanatory `#` comments. */
export function commandLines(text: string): string {
  return text
    .split('\n')
    .filter((l) => l.trim() !== '' && !l.trim().startsWith('#'))
    .join('\n');
}

function Sub({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="enroll-sub">
      <div className="enroll-sub-title">{title}</div>
      {children}
    </div>
  );
}

/** Step 2: how the agent gets onto the host. Only methods the repository provides (docs/install/INSTALL.md §2, §8, §9). */
function InstallAgentStep({ bundle, windows, linux }: { bundle: string; windows: boolean; linux: boolean }) {
  return (
    <div className="stack">
      <p className="enroll-lead">
        This server does not distribute the agent. Copy the ILIOS release files you installed the server from onto the host
        (see <span className="mono">docs/install/INSTALL.md</span>, sections 8 and 9).
      </p>
      {windows ? (
        <div className="enroll-cmd">
          <div className="row">
            <OsBadge os="windows" />
            <span className="enroll-cmd-hint">Elevated PowerShell 7 (Run as Administrator).</span>
          </div>
          <Sub title="Release zip: install and enroll with one command (then skip step 3)">
            <p className="small enroll-note">
              Unzip <span className="mono">ilios-&lt;version&gt;-windows-x86_64.zip</span>, open PowerShell in the folder{' '}
              <span className="mono">ilios-&lt;version&gt;-windows-x86_64</span> inside it and run:
            </p>
            <CodeBlock copy>{`pwsh .\\install\\install-agent.ps1 -Bundle '${bundle}'`}</CodeBlock>
            <p className="small enroll-note">
              To keep the bundle out of the shell history, save it from “Raw enrollment bundle” below to a file and use{' '}
              <span className="mono">-BundleFile .\bundle.txt</span> instead.
            </p>
          </Sub>
          <Sub title="Or MSI: install only, then enroll and set the state folder permissions in step 3">
            <CodeBlock copy>{'msiexec /i ilios-agent-<version>-x64.msi /qn'}</CodeBlock>
          </Sub>
        </div>
      ) : null}
      {linux ? (
        <div className="enroll-cmd">
          <div className="row">
            <OsBadge os="linux" />
            <span className="enroll-cmd-hint">Run as root (or with sudo) on a systemd host.</span>
          </div>
          <Sub title="Release tarball: install and enroll with one command (then skip step 3)">
            <p className="small enroll-note">
              Unpacking <span className="mono">ilios-&lt;version&gt;-linux-x86_64.tar.gz</span> creates the folder{' '}
              <span className="mono">ilios-&lt;version&gt;-linux-x86_64</span>; the commands below enter it.
            </p>
            <CodeBlock copy>
              {`tar xzf ilios-<version>-linux-x86_64.tar.gz && cd ilios-<version>-linux-x86_64\nsudo ./install/install-agent.sh --bundle '${bundle}'`}
            </CodeBlock>
          </Sub>
          <Sub title="Or a package: install only, then enroll in step 3">
            <CodeBlock copy>{'sudo apt install ./ilios-agent_<version>-1_amd64.deb\n# or: sudo dnf install ./ilios-agent-<version>-1.x86_64.rpm'}</CodeBlock>
          </Sub>
        </div>
      ) : null}
    </div>
  );
}

export default function EnrollmentPage() {
  const [sp] = useSearchParams();
  const toast = useToast();
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const systems = asItems(sysQ.data);
  const [choice, setChoice] = useState(sp.get('system_id') ?? '');
  const [newName, setNewName] = useState('');
  const [newEnv, setNewEnv] = useState('production');
  const [opts, setOpts] = useState({ name: '', max_uses: '1', expires_in_hours: '24' });
  const [result, setResult] = useState<EnrollmentCreateResponse | null>(null);
  // what the form said when the command was created, for the collapsed summary
  const snapshot = useRef({ systemName: '', hours: '24', uses: '1' });
  const found = useConnectedHost(result);
  // same query as the list below, so revoking there shows up here at once
  const tokenQ = useApiQuery<ListResponse<EnrollmentToken>>('/enrollment-tokens', { limit: 500 }, { enabled: !!result });
  const dead = result ? deadTokenState(asItems(tokenQ.data), result.record) : null;

  // with no system yet the only sensible choice is to create one
  const creating = choice === NEW_SYSTEM || (!sysQ.isPending && systems.length === 0 && !choice);
  const systemOk = creating ? newName.trim().length > 0 : choice !== '';

  const create = useApiMutation(
    async () => {
      let systemId = choice;
      if (creating) {
        const s = await api.post<SystemRecord>('/systems', newSystemBody(newName, newEnv));
        systemId = s.id;
        // keep the new system selected so a retry does not create it twice
        setChoice(s.id);
      }
      return api.post<EnrollmentCreateResponse>('/enrollment-tokens', {
        system_id: systemId,
        name: opts.name.trim() || undefined,
        max_uses: opts.max_uses ? Number(opts.max_uses) : undefined,
        expires_in_hours: opts.expires_in_hours ? Number(opts.expires_in_hours) : undefined,
      });
    },
    {
      invalidate: ['/enrollment-tokens', '/systems', '/dashboard'],
      onSuccess: (r) => {
        setResult(r);
        toast.success('Install command created');
      },
    },
  );

  function reset() {
    create.reset();
    setResult(null);
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    if (result || create.isPending) return;
    snapshot.current = {
      systemName: creating ? newName.trim() : (systems.find((x) => x.id === choice)?.name ?? ''),
      hours: opts.expires_in_hours || '24',
      uses: opts.max_uses || '1',
    };
    create.mutate();
  }

  return (
    <Page
      width="reading"
      className="enroll-page"
      asideLabel="How adding a host works"
      aside={
        <>
          <Panel title="How it works">
            <ol className="enroll-how small">
              <li>Choose the system the host belongs to, or create a new one.</li>
              <li>Install the agent on the host from the ILIOS release files.</li>
              <li>Run the enrollment command (or the one-command install) on the host.</li>
              <li>The host connects by itself and appears in the Agents list, usually within a minute.</li>
            </ol>
          </Panel>
          <Disclosure title="Security details" id="enr-security">
            <ul className="enroll-how small">
              <li>The command carries the server address, the fingerprint of the server’s certificate authority (CA) and a one-time secret.</li>
              <li>The agent checks the server against that pinned CA, generates its private key on the host and sends only a certificate signing request (CSR).</li>
              <li>The server answers with a client certificate bound to a new agent identity. The private key never leaves the host.</li>
            </ul>
          </Disclosure>
        </>
      }
    >
      <Link to="/agents" className="back-link">
        <ArrowLeft size={14} aria-hidden /> Agents
      </Link>
      <PageHeader
        icon={<Plus size={20} />}
        title="Add a host"
        subtitle="Install the ILIOS agent on a Windows or Linux machine so that it reports to this server."
      />
      {(() => {
        const sm = enrollmentSummary({ created: !!result, connected: found, dead: found ? null : dead, systemName: snapshot.current.systemName });
        return <Summary tone={sm.tone}>{sm.text}</Summary>;
      })()}
      <PageGuide id="page-enroll" title="What adding a host does">
        <p>
          You create a one-time install command for a system, run it once on the computer, and the computer then reports by itself. Nothing is opened on the computer
          for incoming connections.
        </p>
      </PageGuide>
      <Panel>
        <Lifecycle label="Steps to add a host" steps={enrollmentSteps({ created: !!result, connected: !!found, dead: found ? null : dead })} />
        <p className="enroll-note" style={{ marginTop: 10 }}>
          What happens on the computer: a service (the agent) is installed and starts by itself. It connects out to this server on the agent port (8444 unless your
          administrator changed it) and sends events; nothing on the host listens for connections from the network.
        </p>
      </Panel>
      <div className="enroll-steps">
          {result && dead && !found ? (
            <Panel>
              <CommandUnusable reason={dead} onAnother={reset} />
            </Panel>
          ) : result ? (
            <Panel>
              <StepHead n={1} done>Where does this host belong?</StepHead>
              <div className="enroll-summary">
                <span>
                  Host for <strong>{snapshot.current.systemName || 'the chosen system'}</strong>, valid {snapshot.current.hours} h
                  {snapshot.current.uses === '1' ? '' : `, up to ${snapshot.current.uses} hosts`}
                </span>
                <Button onClick={reset}>
                  Create another command
                </Button>
              </div>
            </Panel>
          ) : (
          <Panel>
            <form className="stack" onSubmit={submit}>
              <div>
                <StepHead n={1}>Where does this host belong?</StepHead>
                <p className="enroll-lead">
                  A <Term help="A group of hosts that belong together, for example one application or one site. Events and incidents are grouped by system.">system</Term>{' '}
                  is a group of hosts that belong together, for example one application or one site.
                </p>
                <div className="form-grid">
                  <Field label="System" htmlFor="enr-sys" required className="full">
                    <Select
                      id="enr-sys"
                      value={creating ? NEW_SYSTEM : choice}
                      onChange={(e) => setChoice(e.target.value)}
                      placeholder={sysQ.isPending ? 'Loading…' : 'Choose a system'}
                      options={[...systems.map((s) => ({ value: s.id, label: s.name })), { value: NEW_SYSTEM, label: '＋ Create a new system…' }]}
                    />
                  </Field>
                  {creating ? (
                    <>
                      <Field label="New system name" htmlFor="enr-new-name" required className="full" hint="For example “Web shop” or “Office network”. You can add more details later.">
                        <Input id="enr-new-name" value={newName} onChange={(e) => setNewName(e.target.value)} autoFocus={systems.length > 0} />
                      </Field>
                      <Field label="Environment" htmlFor="enr-new-env" className="full" hint="A label for the Systems list and its filter. You can change it later.">
                        <Select id="enr-new-env" value={newEnv} onChange={(e) => setNewEnv(e.target.value)} options={ENVIRONMENTS} />
                      </Field>
                    </>
                  ) : null}
                </div>
              </div>

              <Disclosure title="Options" id="enr-options" flush>
                <div className="form-grid" style={{ padding: 14 }}>
                  <Field label="Label" htmlFor="enr-name" className="full" hint="Optional note to recognise this command later, for example the host name.">
                    <Input id="enr-name" value={opts.name} onChange={(e) => setOpts({ ...opts, name: e.target.value })} />
                  </Field>
                  <Field label="Hosts that may use this command" htmlFor="enr-uses" hint="Use 1 for a single host, more to roll the same command out to several.">
                    <Input id="enr-uses" type="number" min={1} mono value={opts.max_uses} onChange={(e) => setOpts({ ...opts, max_uses: e.target.value })} />
                  </Field>
                  <Field label="Valid for (hours)" htmlFor="enr-exp" hint="After this the command stops working.">
                    <Input id="enr-exp" type="number" min={1} mono value={opts.expires_in_hours} onChange={(e) => setOpts({ ...opts, expires_in_hours: e.target.value })} />
                  </Field>
                </div>
              </Disclosure>

              {create.error ? <InlineError error={create.error} /> : null}
              <div className="form-actions">
                <Button type="submit" variant="primary" loading={create.isPending} disabled={!systemOk}>
                  Create install command
                </Button>
              </div>
            </form>
          </Panel>
          )}

          {result && !(dead && !found) ? (
            <Panel>
              <div className="stack">
                <div className="banner banner-warn" role="alert">
                  <TriangleAlert size={14} aria-hidden /> Copy the commands now. They are shown only once; the server keeps just a hash and cannot display them again.
                  {result.record?.expires_at ? (
                    <>
                      {' '}
                      <ValidFor record={result.record} />, {result.record.max_uses === 1 ? 'for 1 host' : `for up to ${result.record.max_uses} hosts`}.
                    </>
                  ) : null}
                </div>
                <div>
                  <StepHead n={2}>Install the agent on the host</StepHead>
                  <InstallAgentStep bundle={result.bundle} windows={!!result.install?.windows} linux={!!result.install?.linux} />
                </div>
                <div className="stack">
                  <StepHead n={3}>Enroll it</StepHead>
                  <p className="enroll-lead">
                    Run this on the host once the agent is installed. If you used a one-command install above, it is already enrolled: skip to step 4.
                  </p>
                  {result.install?.windows ? (
                    <div className="enroll-cmd">
                      <div className="row">
                        <OsBadge os="windows" />
                        <span className="enroll-cmd-hint">Run in PowerShell as Administrator on the host.</span>
                      </div>
                      <CodeBlock copy>{commandLines(result.install.windows)}</CodeBlock>
                    </div>
                  ) : null}
                  {result.install?.linux ? (
                    <div className="enroll-cmd">
                      <div className="row">
                        <OsBadge os="linux" />
                        <span className="enroll-cmd-hint">Run as root (or with sudo) in a shell on the host.</span>
                      </div>
                      <CodeBlock copy>{commandLines(result.install.linux)}</CodeBlock>
                    </div>
                  ) : null}
                  <Disclosure title="Raw enrollment bundle" id="enr-bundle">
                    <div className="row" style={{ alignItems: 'flex-start', flexWrap: 'nowrap' }}>
                      <div className="secret-box grow">{result.bundle}</div>
                      <CopyButton value={result.bundle} label="Copy bundle" />
                    </div>
                  </Disclosure>
                </div>
                <div>
                  <StepHead n={4} done={!!found}>{dead && !found ? 'The command can no longer be used' : 'Waiting for the host to connect'}</StepHead>
                  {dead && !found ? <CommandUnusable reason={dead} onAnother={reset} /> : <WaitingForHost found={found} />}
                </div>
              </div>
            </Panel>
          ) : null}
      </div>

      <Panel title="Install commands" flush>
        <EnrollmentTokens />
      </Panel>
    </Page>
  );
}
