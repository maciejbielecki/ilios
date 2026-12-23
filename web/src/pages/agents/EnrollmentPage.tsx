import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ArrowLeft, CheckCircle2, LoaderCircle, Plus, TriangleAlert } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Agent, EnrollmentCreateResponse, EnrollmentToken, ListResponse, SystemRecord } from '../../api/types';
import { Time } from '../../components/badges';
import { Lifecycle, type LifecycleStep } from '../../components/Lifecycle';
import { useToast } from '../../components/Toasts';
import { Button, Disclosure, Field, InlineError, Input, Page, PageHeader, Panel, Select, Term } from '../../components/ui';
import { PageGuide } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { ENVIRONMENTS, newSystemBody } from '../systems/SystemFormModal';
import { EnrollmentTokens } from './EnrollmentTokens';
import { InstallSteps, type InstallOs } from './InstallSteps';
import { tokenState, type TokenStateKey } from './tokens';
import { useReleaseFiles } from '../../lib/release';
import '../../styles/agents.css';
import { t, tc, tn } from '../../i18n';
import { T, TN } from '../../i18n/T';

const NEW_SYSTEM = '__new__';

/** Agents of `systemId` that enrolled after the install code was created, newest first. */
export function connectedAgents(agents: Agent[], since: string | undefined): Agent[] {
  const ms = since ? Date.parse(since) : NaN;
  if (Number.isNaN(ms)) return [];
  return agents.filter((a) => a.enrolled_at && Date.parse(a.enrolled_at) >= ms - 1000).sort((a, b) => Date.parse(b.enrolled_at) - Date.parse(a.enrolled_at));
}

export interface EnrollProgress {
  /** Computers that used this code. */
  connected: number;
  /** Computers the code was made for. */
  total: number;
  complete: boolean;
}

/**
 * How many of the expected computers have connected. The code's own use counter is exact; until the list knows the
 * code, the computers that appeared in its system since then stand in for it.
 */
export function enrollProgress(record: EnrollmentToken, tokens: EnrollmentToken[], agents: Agent[]): EnrollProgress {
  const listed = tokens.find((token) => token.id === record.id);
  const total = Math.max(1, record.max_uses);
  const connected = Math.min(total, listed ? listed.uses : connectedAgents(agents, record.created_at).length);
  return { connected, total, complete: connected >= total };
}

const POLL_MS = 5000;

/** Follows the code and the system's agents until every expected computer has connected. */
function useEnrollment(result: EnrollmentCreateResponse | null) {
  const [done, setDone] = useState(false);
  const every = result && !done ? POLL_MS : false;
  // the same query as the list below, so revoking there shows up here at once
  const tokenQ = useApiQuery<ListResponse<EnrollmentToken>>('/enrollment-tokens', { limit: 500 }, { enabled: !!result, refetchInterval: every });
  const agentQ = useApiQuery<ListResponse<Agent>>('/agents', { system_id: result?.record.system_id, limit: 500 }, { enabled: !!result, refetchInterval: every, staleTime: 0 });
  const tokens = asItems(tokenQ.data);
  const agents = result ? connectedAgents(asItems(agentQ.data), result.record.created_at) : [];
  const progress = result ? enrollProgress(result.record, tokens, asItems(agentQ.data)) : null;
  const complete = progress?.complete ?? false;
  // the counter may be ahead of the list of agents: go on until the computer can be named
  const named = agents.length > 0;
  useEffect(() => setDone(complete && named), [complete, named]);
  return { agents, progress, dead: result && !complete ? deadTokenState(tokens, result.record) : null };
}

/** "1 day" / "36 hours" for the time between creating the command and its expiry; in Polish as it stands after "przez". */
export function validityLabel(createdAt: string | undefined, expiresAt: string): string {
  const start = createdAt ? Date.parse(createdAt) : NaN;
  const end = Date.parse(expiresAt);
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return '';
  const hours = Math.max(1, Math.round((end - start) / 3_600_000));
  if (hours >= 24 && hours % 24 === 0) {
    return tn(hours / 24, '{n} day', '{n} days');
  }
  return tn(hours, '{n} hour', '{n} hours');
}

/**
 * Why the shown command can no longer enroll a host, from the token list; `null` while it still can
 * (or while the list does not know it yet).
 */
export function deadTokenState(tokens: EnrollmentToken[], record: EnrollmentToken, now: number = Date.now()): TokenStateKey | null {
  const listed = tokens.find((token) => token.id === record.id);
  const key = tokenState(listed ?? record, now).key;
  return key === 'active' ? null : key;
}

/** Where the user is, for the stepper above the form: choose, install, wait for the computers. */
export function enrollmentSteps(state: { created: boolean; progress: EnrollProgress | null; dead: TokenStateKey | null }): LifecycleStep[] {
  const { created, progress, dead } = state;
  const complete = progress?.complete ?? false;
  const some = !!progress && progress.connected > 0;
  // a code that no longer works puts the user back at the start: exactly one step is current
  const at = dead ? 1 : some ? 3 : created ? 2 : 1;
  const st = (n: number): LifecycleStep['state'] => (complete ? 'done' : n < at ? 'done' : n === at ? 'current' : 'upcoming');
  const why = dead ? DEAD_REASON[dead] : '';
  return [
    {
      id: 'system',
      label: t('Choose'),
      state: st(1),
      caption: dead ? t('the last code no longer works') : created ? t('install code created') : t('Windows or Linux, and how many'),
      next: dead ? <>{why} {t('Create another install code to continue.')}</> : <>{t('Say what kind of computer it is and where it belongs, then create the install code.')}</>,
    },
    { id: 'install', label: t('Install the agent'), state: st(2), caption: t('on the computer'), next: <>{t('Follow the steps below on the computer.')}</> },
    {
      id: 'connect',
      label: t('Computer connects'),
      state: st(3),
      caption: progress && some ? progressText(progress) : t('appears here by itself'),
      next: <>{t('Install the agent on the other computers in the same way.')}</>,
    },
  ];
}

/** "12 of 50 connected" / "connected". */
export function progressText(p: EnrollProgress): string {
  return p.total === 1 ? (p.complete ? t('connected') : t('not connected yet')) : t('{connected} of {total} connected', { connected: p.connected, total: p.total });
}

/** The lead sentence: what state the installation is in and what to do next. */
export function enrollmentSummary(state: {
  created: boolean;
  progress: EnrollProgress | null;
  latest: Agent | undefined;
  dead: TokenStateKey | null;
  systemName: string;
}): { tone: 'ok' | 'warn' | 'neutral'; text: string } {
  const p = state.progress;
  if (p?.complete) {
    if (p.total > 1) return { tone: 'ok', text: t('All {total} computers are connected and report to this server.', { total: p.total }) };
    const name = state.latest?.name || state.latest?.hostname;
    return { tone: 'ok', text: name ? t('Connected: {name} is reporting to this server.', { name }) : t('Connected: the computer is reporting to this server.') };
  }
  if (state.dead) {
    const rest = p && p.connected > 0 ? t('{connected} of {total} computers are connected; create another code for the others.', { connected: p.connected, total: p.total }) : t('No computer can connect with it any more; create another code.');
    return { tone: 'warn', text: `${DEAD_REASON[state.dead]} ${rest}` };
  }
  if (p && p.connected > 0) return { tone: 'neutral', text: t('{connected} of {total} computers are connected. Install the agent on the others.', { connected: p.connected, total: p.total }) };
  if (state.created) return { tone: 'neutral', text: t('Waiting for the computer to connect. Follow the steps below on the computer.') };
  return { tone: 'neutral', text: t('Three steps: choose the kind of computer, install the agent there, and watch it appear here.') };
}

function ValidFor({ record, computers }: { record: EnrollmentToken; computers: number }) {
  const validity = validityLabel(record.created_at, record.expires_at);
  const time = <Time value={record.expires_at} absolute />;
  return validity ? (
    <TN n={computers} one="Valid for {validity} (until {time}), for {n} computer." other="Valid for {validity} (until {time}), for up to {n} computers." values={{ validity, time }} />
  ) : (
    <TN n={computers} one="Valid until {time}, for {n} computer." other="Valid until {time}, for up to {n} computers." values={{ time }} />
  );
}

const DEAD_REASON: Record<TokenStateKey, string> = {
  active: '',
  revoked: t('This install code was revoked.'),
  expired: t('This install code has expired.'),
  used: t('This install code has been used up.'),
};

function CodeUnusable({ reason, onAnother }: { reason: TokenStateKey; onAnother: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  // the control that revoked the code is gone and the closed dialog leaves focus on <main>: put it on the way forward
  useEffect(() => {
    const ms = window.setTimeout(() => {
      const a = document.activeElement;
      if (!a || a === document.body || a.tagName === 'MAIN' || a.id === 'main') box.current?.querySelector('button')?.focus();
    }, 250);
    return () => window.clearTimeout(ms);
  }, []);
  return (
    <div ref={box} className="banner banner-warn enroll-expired" role="status">
      <TriangleAlert size={16} aria-hidden />
      <div className="grow">
        <strong>{t('No longer waiting for a computer.')}</strong>
        <div>{DEAD_REASON[reason]} {t('No computer can connect with it any more.')}</div>
      </div>
      <Button onClick={onAnother}>{t('Create another code')}</Button>
    </div>
  );
}

const SHOWN_NAMES = 10;

function Waiting({ os, progress, agents }: { os: InstallOs; progress: EnrollProgress; agents: Agent[] }) {
  const names = agents.slice(0, SHOWN_NAMES);
  const first = names[0]?.name || names[0]?.hostname;
  return (
    <div className="stack-sm">
      {progress.total > 1 ? (
        <div className="stack-sm">
          <strong role="status">
            {t('{connected} of {total} connected', { connected: progress.connected, total: progress.total })}
          </strong>
          <progress className="enroll-progress" aria-label={t('Connected computers')} value={progress.connected} max={progress.total} />
        </div>
      ) : null}
      {progress.complete ? (
        <div className="banner banner-good" role="status">
          <CheckCircle2 size={16} aria-hidden />
          <div>
            <strong>{progress.total > 1 ? t('All computers are connected.') : first ? t('Connected: {name}', { name: first }) : t('Connected: the computer')}</strong>
            <div>
              {progress.total === 1 && names[0] ? (
                <Link to={`/agents/${names[0].id}`}>{first ? t('Open {name}', { name: first }) : t('Open agent {id}', { id: names[0].id.slice(0, 8) })}</Link>
              ) : (
                <Link to="/agents">{t('Open the list of agents')}</Link>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="banner banner-info enroll-waiting" role="status">
          <LoaderCircle size={16} className="spin" aria-hidden />
          <div>
            <strong>{progress.connected > 0 ? t('Waiting for the other computers.') : t('No computer has connected yet.')}</strong>
            <div>{t('This page updates by itself, usually within a minute after the installation.')}</div>
            {os === 'windows' ? (
              <div className="small">
                <T text={'Nothing happening? If Setup showed an error, the reason is in <file>C:\\ProgramData\\ILIOS\\setup-error.txt</file> on the computer. Otherwise run <command>& "$env:ProgramFiles\\ILIOS\\ilios-agent.exe" status</command> there in PowerShell as administrator.'} tags={{ file: (c) => <span className="mono">{c}</span>, command: (c) => <span className="mono">{c}</span> }} />
              </div>
            ) : (
              <div className="small">
                <T text="Nothing happening? Run <command>sudo ilios-agent status</command> on the computer: it says whether it can reach this server." tags={{ command: (c) => <span className="mono">{c}</span> }} />
              </div>
            )}
          </div>
        </div>
      )}
      {progress.total > 1 && names.length > 0 ? (
        <p className="small" style={{ margin: 0 }}>
          {t('Connected last:')}{' '}
          {names.map((a, i) => (
            <span key={a.id}>
              {i > 0 ? ', ' : ''}
              <Link to={`/agents/${a.id}`}>{a.name || a.hostname}</Link>
            </span>
          ))}
        </p>
      ) : null}
    </div>
  );
}

function StepHead({ n, done, children }: { n: number; done?: boolean; children: string }) {
  return (
    <h2 className={`enroll-step-head${done ? ' enroll-step-done' : ''}`}>
      <span className="enroll-step-num" aria-hidden>{done ? '✓' : n}</span>
      {children}
      {done ? <span className="sr-only">{' '}{t('(done)')}</span> : null}
    </h2>
  );
}

const OS_CHOICES: { value: InstallOs; label: string; help: string }[] = [
  { value: 'windows', label: 'Windows', help: t('Setup wizard, one code to paste.') },
  { value: 'linux', label: 'Linux', help: t('Package or script, with systemd.') },
];

function OsChoice({ value, onChange }: { value: InstallOs | null; onChange: (v: InstallOs) => void }) {
  return (
    <fieldset className="os-choice">
      <legend>{t('What kind of computer is it?')}</legend>
      {OS_CHOICES.map((o) => (
        <label key={o.value} className={value === o.value ? 'is-chosen' : undefined}>
          <input type="radio" name="enr-os" value={o.value} checked={value === o.value} onChange={() => onChange(o.value)} />
          <span>
            <strong>{o.label}</strong>
            <span className="small muted">{o.help}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

const MAX_COMPUTERS = 10_000;

export default function EnrollmentPage() {
  const [sp] = useSearchParams();
  const toast = useToast();
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const systems = asItems(sysQ.data);
  const [choice, setChoice] = useState(sp.get('system_id') ?? '');
  const [newName, setNewName] = useState('');
  const [newEnv, setNewEnv] = useState('production');
  const [os, setOs] = useState<InstallOs | null>(null);
  const [count, setCount] = useState('1');
  const [opts, setOpts] = useState({ name: '', expires_in_hours: '24' });
  const files = useReleaseFiles();
  const [result, setResult] = useState<EnrollmentCreateResponse | null>(null);
  // what the form said when the code was created, for the collapsed summary
  const snapshot = useRef({ systemName: '', hours: '24' });
  const { agents, progress, dead } = useEnrollment(result);

  // with no system yet the only sensible choice is to create one
  const creating = choice === NEW_SYSTEM || (!sysQ.isPending && systems.length === 0 && !choice);
  const systemOk = creating ? newName.trim().length > 0 : choice !== '';
  const computers = Number(count);
  const countOk = Number.isInteger(computers) && computers >= 1 && computers <= MAX_COMPUTERS;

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
        max_uses: computers,
        expires_in_hours: opts.expires_in_hours ? Number(opts.expires_in_hours) : undefined,
      });
    },
    {
      invalidate: ['/enrollment-tokens', '/systems', '/dashboard'],
      onSuccess: (r) => {
        setResult(r);
        toast.success(t('Install code created'));
      },
    },
  );

  function reset() {
    create.reset();
    setResult(null);
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    if (result || create.isPending || !os || !systemOk || !countOk) return;
    snapshot.current = {
      systemName: creating ? newName.trim() : (systems.find((x) => x.id === choice)?.name ?? ''),
      hours: opts.expires_in_hours || '24',
    };
    create.mutate();
  }

  return (
    <Page
      width="reading"
      className="enroll-page"
      asideLabel={t('How adding a computer works')}
      aside={
        <>
          <Panel title={t('How it works')}>
            <ol className="enroll-how small">
              <li>{t('Choose Windows or Linux and the system the computer belongs to.')}</li>
              <li>{t('Install the agent on the computer and give it the install code.')}</li>
              <li>{t('The computer connects by itself and appears in the Agents list, usually within a minute.')}</li>
            </ol>
          </Panel>
          <Disclosure title={t('Security details')} id="enr-security">
            <ul className="enroll-how small">
              <li>{t('The code carries the server address, the fingerprint of the server’s certificate authority (CA) and a secret that works only for the chosen number of computers and time.')}</li>
              <li>{t('The agent checks the server against that pinned CA, generates its private key on the computer and sends only a certificate signing request (CSR).')}</li>
              <li>{t('The server answers with a client certificate bound to a new agent identity. The private key never leaves the computer.')}</li>
            </ul>
          </Disclosure>
        </>
      }
    >
      <Link to="/agents" className="back-link">
        <ArrowLeft size={14} aria-hidden />{' '}{t('Agents')}
      </Link>
      <PageHeader icon={<Plus size={20} />} title={t('Add computer')} subtitle={t('Install the ILIOS agent on a Windows or Linux computer so that it reports to this server.')} />
      {(() => {
        const sm = enrollmentSummary({ created: !!result, progress, latest: agents[0], dead, systemName: snapshot.current.systemName });
        return <Summary tone={sm.tone}>{sm.text}</Summary>;
      })()}
      <PageGuide id="page-enroll" title={t('What adding a computer does')}>
        <p>
          {t('A service (the agent) is installed on the computer and starts by itself. It connects out to this server on the agent port (8444 unless your administrator changed it) and sends events. Nothing on the computer listens for connections from the network.')}
        </p>
      </PageGuide>
      <Panel>
        <Lifecycle label={t('Steps to add a computer')} steps={enrollmentSteps({ created: !!result, progress, dead })} />
      </Panel>
      <div className="enroll-steps">
        {result && dead ? (
          <Panel>
            <CodeUnusable reason={dead} onAnother={reset} />
          </Panel>
        ) : result && os && progress ? (
          <>
            <Panel>
              <StepHead n={1} done>
                {t('What do you want to add?')}
              </StepHead>
              <div className="enroll-summary">
                <span>
                  <TN
                    n={progress.total}
                    one="{os}, for {system}, valid {hours} h"
                    other="{os}, for {system}, valid {hours} h, up to {n} computers"
                    values={{ os: os === 'windows' ? 'Windows' : 'Linux', system: <strong>{snapshot.current.systemName || t('the chosen system')}</strong>, hours: snapshot.current.hours }}
                  />
                </span>
                <Button onClick={reset}>{t('Create another code')}</Button>
              </div>
            </Panel>
            <Panel>
              <div className="stack">
                <div className="banner banner-warn" role="alert">
                  <TriangleAlert size={14} aria-hidden />{' '}{t('The code is shown only once. Whoever has it can add a computer to this server, so do not publish it.')}{' '}<ValidFor record={result.record} computers={progress.total} />
                </div>
                <div>
                  <StepHead n={2} done={progress.complete}>
                    {t('Install the agent')}
                  </StepHead>
                  <InstallSteps os={os} code={result.bundle} commands={result.install ?? {}} files={files} many={progress.total > 1} />
                </div>
                <div>
                  <StepHead n={3} done={progress.complete}>
                    {t('Wait until it connects')}
                  </StepHead>
                  <Waiting os={os} progress={progress} agents={agents} />
                </div>
              </div>
            </Panel>
          </>
        ) : (
          <Panel>
            <form className="stack" onSubmit={submit}>
              <StepHead n={1}>{t('What do you want to add?')}</StepHead>
              <OsChoice value={os} onChange={setOs} />
              <div className="form-grid">
                <Field
                  label={t('Number of computers')}
                  htmlFor="enr-uses"
                  required
                  className="full"
                  error={countOk ? null : t('Enter a number from 1 to {max}.', { max: MAX_COMPUTERS })}
                  hint={t('One code works for all of them. With more than one, you also get the command for an installation without questions.')}
                >
                  <Input id="enr-uses" type="number" min={1} max={MAX_COMPUTERS} mono value={count} onChange={(e) => setCount(e.target.value)} />
                </Field>
                <Field
                  label={t('System')}
                  htmlFor="enr-sys"
                  required
                  className="full"
                  hint={
                    <T
                      text="A <term/> is a group of computers that belong together, for example one application or one site."
                      tags={{ term: () => <Term help={t('A group of computers that belong together, for example one application or one site. Events and incidents are grouped by system.')}>{tc('first word of a sentence', 'system')}</Term> }}
                    />
                  }
                >
                  <Select
                    id="enr-sys"
                    value={creating ? NEW_SYSTEM : choice}
                    onChange={(e) => setChoice(e.target.value)}
                    placeholder={sysQ.isPending ? t('Loading…') : t('Choose a system')}
                    options={[...systems.map((s) => ({ value: s.id, label: s.name })), { value: NEW_SYSTEM, label: t('＋ Create a new system…') }]}
                  />
                </Field>
                {creating ? (
                  <>
                    <Field label={t('New system name')} htmlFor="enr-new-name" required className="full" hint={t('For example “Web shop” or “Office network”. You can add more details later.')}>
                      <Input id="enr-new-name" value={newName} onChange={(e) => setNewName(e.target.value)} autoFocus={systems.length > 0} />
                    </Field>
                    <Field label={t('Environment')} htmlFor="enr-new-env" className="full" hint={t('A label for the Systems list and its filter. You can change it later.')}>
                      <Select id="enr-new-env" value={newEnv} onChange={(e) => setNewEnv(e.target.value)} options={ENVIRONMENTS} />
                    </Field>
                  </>
                ) : null}
              </div>

              <Disclosure title={t('Options')} id="enr-options" flush>
                <div className="form-grid" style={{ padding: 14 }}>
                  <Field label={t('Valid for (hours)')} htmlFor="enr-exp" hint={t('After this the code stops working. Allow more time for many computers: 168 hours are 7 days.')}>
                    <Input id="enr-exp" type="number" min={1} max={8760} mono value={opts.expires_in_hours} onChange={(e) => setOpts({ ...opts, expires_in_hours: e.target.value })} />
                  </Field>
                  <Field label={t('Label')} htmlFor="enr-name" className="full" hint={t('Optional note to recognise this code later, for example the computer’s name.')}>
                    <Input id="enr-name" value={opts.name} onChange={(e) => setOpts({ ...opts, name: e.target.value })} />
                  </Field>
                </div>
              </Disclosure>

              {create.error ? <InlineError error={create.error} /> : null}
              <div className="form-actions">
                <Button type="submit" variant="primary" loading={create.isPending} disabled={!os || !systemOk || !countOk}>
                  {t('Create install code')}
                </Button>
              </div>
              {!os ? <p className="field-hint">{t('Choose Windows or Linux first.')}</p> : null}
            </form>
          </Panel>
        )}
      </div>

      <Panel title={t('Install codes')} flush>
        <EnrollmentTokens />
      </Panel>
    </Page>
  );
}
