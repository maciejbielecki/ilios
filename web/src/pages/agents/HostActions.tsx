// The computer page: whether ILIOS may isolate this computer or stop a process on it, what is missing when it may
// not, the isolation in force and the latest orders (docs/api/REST.md "Host actions").

import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { CheckCircle2, CircleDashed, Unplug, Wrench } from 'lucide-react';
import { asItems } from '../../api/client';
import { rowsInterval, useHostResponse, type HostActionKind, type HostOrder, type HostResponse } from '../../api/hostActions';
import { useApiQuery } from '../../api/hooks';
import type { Agent, ListResponse, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { CodeBlock } from '../../components/JsonView';
import { Badge, Button, Disclosure, InlineError, Panel, Skeleton } from '../../components/ui';
import { formatShortDateTime } from '../../lib/format';
import { isIsolated, orderKind, orderSentences, orderTone, orderWord } from '../../lib/hostOrders';
import { actionPhrase, proposerPhrase } from '../approvals/approvalModel';
import { IsolateDialog, obstacle, ReleaseDialog } from './HostActionDialogs';
import { listAnd, t, tServer } from '../../i18n';
import { T } from '../../i18n/T';

/** The answer for this page, asked again when the agent reports another isolation than before. */
export function useHostActions(agent: Agent) {
  const { can } = useAuth();
  const q = useHostResponse(can('remediation:read') && agent.status !== 'revoked' ? agent.id : null);
  const reported = (agent.health as { response?: { isolation?: { order_id?: string } | null } } | undefined)?.response?.isolation?.order_id ?? null;
  const seen = useRef(reported);
  const { refetch } = q;
  useEffect(() => {
    if (seen.current === reported) return;
    seen.current = reported;
    void refetch();
  }, [reported, refetch]);
  return q;
}

type HostQuery = ReturnType<typeof useHostActions>;

const nameOf = (a: Agent) => a.name || a.hostname;

export function IsolationBanner({ agent, q }: { agent: Agent; q: HostQuery }) {
  const { can } = useAuth();
  const [ending, setEnding] = useState(false);
  const i = q.data?.isolation;
  if (!q.data || !isIsolated(i)) return null;
  const why = obstacle(q.data, 'agent_release_host');
  return (
    <div className="banner banner-warn status-banner" role="status">
      <Unplug size={16} aria-hidden />
      <div className="grow">
        <strong>{t('This computer is isolated from the network until {time}.', { time: formatShortDateTime(i.until) })}</strong>{' '}
        {i.confirmed
          ? t('Only the ILIOS server, DNS and DHCP are reachable from it. Remote desktop, SSH and file shares do not work.')
          : t('The computer is still checking whether it reaches this server. If it does not within 2 minutes, it ends the isolation itself.')}
        {why ? <div className="small">{t('Ending it from here is not possible now: {reason}', { reason: why })}</div> : null}
      </div>
      {can('remediation:propose') && !why ? <Button onClick={() => setEnding(true)}>{t('End the isolation')}</Button> : null}
      {ending ? <ReleaseDialog agentId={agent.id} computer={nameOf(agent)} onClose={() => setEnding(false)} /> : null}
    </div>
  );
}

const KINDS = (['isolate_host', 'release_host', 'stop_process'] satisfies HostActionKind[]).map((kind) => ({ kind, name: orderKind(kind) }));

const ACTIONS_LINE = 'actions = ["isolate_host", "release_host", "stop_process"]';
const RESPONSE_LINES = `[response]\nenabled = true\n${ACTIONS_LINE}`;
const PRIVILEGE_LINE = 'privilege_mode = "separated"';
const FILES = {
  windows: {
    path: '%ProgramData%\\ILIOS\\agent\\agent.toml',
    check: '& "$env:ProgramFiles\\ILIOS\\ilios-agent.exe" response check',
    restart: 'Restart-Service ilios-agent-helper, ilios-agent',
  },
  linux: { path: '/etc/ilios/agent.toml', check: 'sudo ilios-agent response check', restart: 'sudo systemctl restart ilios-agent-helper ilios-agent' },
};

const code = (c: React.ReactNode) => <span className="mono">{c}</span>;

/** What to change in agent.toml. A section that is there twice, or any other mistake, keeps the agent from starting,
 *  so the check, which reads the same file, comes before the restart. */
function FileSteps({ os, helper, section }: { os: Agent['os_family']; helper: boolean; section: 'whole' | 'actions' | null }) {
  const file = os === 'windows' ? FILES.windows : FILES.linux;
  return (
    <ol className="host-steps small">
      <li>
        <T text="Open {file} as administrator." values={{ file: code(file.path) }} />
      </li>
      {helper ? (
        <li>
          <T text="Change the line that starts with <code>privilege_mode</code> to the line below. If there is none, add it above the first line in square brackets, such as <code>[update]</code>." tags={{ code }} />
          <CodeBlock copy>{PRIVILEGE_LINE}</CodeBlock>
        </li>
      ) : null}
      {section === 'actions' ? (
        <li>
          <T text="The section <code>[response]</code> is already in the file. Change its line <code>actions</code> to the line below, or add it there if it is missing." tags={{ code }} />
          <CodeBlock copy>{ACTIONS_LINE}</CodeBlock>
        </li>
      ) : section === 'whole' ? (
        <li>
          <T text="Look for a line <code>[response]</code> without # in front. If there is none, add these lines at the end of the file. If there is one, change the lines below it instead: with two such sections the agent does not start." tags={{ code }} />
          <CodeBlock copy>{RESPONSE_LINES}</CodeBlock>
        </li>
      ) : null}
      <li>
        {os === 'windows' ? t('Save the file and check it in PowerShell as administrator. The check changes nothing.') : t('Save the file and check it. The check changes nothing. The package nftables has to be installed.')}{' '}
        {t('If it reports an error in the file, correct it before you restart: the agent does not start with such a file.')}
        <CodeBlock copy>{file.check}</CodeBlock>
      </li>
      <li>
        {t('Restart the services:')}
        <CodeBlock copy>{file.restart}</CodeBlock>
      </li>
    </ol>
  );
}

function Lock({ ok, title, children }: { ok: boolean | null; title: string; children?: React.ReactNode }) {
  return (
    <li className="host-lock">
      {ok ? <CheckCircle2 size={16} className="host-lock-ok" aria-hidden /> : <CircleDashed size={16} aria-hidden />}
      <div className="stack-sm" style={{ minWidth: 0 }}>
        <span>
          <strong>{title}</strong> <span className="small muted">{ok === null ? t('not known yet') : ok ? t('done') : t('missing')}</span>
        </span>
        {children}
      </div>
    </li>
  );
}

/** The three things that have to be in place, each with what to do about it. */
export function HostLocks({ data, os }: { data: HostResponse; os: Agent['os_family'] }) {
  const { can } = useAuth();
  const r = data.reported;
  const missing = r?.enabled ? KINDS.filter((k) => !r.actions.includes(k.kind)) : KINDS;
  const unavailable = KINDS.flatMap((k) => (r?.unavailable[k.kind] ? [{ name: k.name, why: tServer(r.unavailable[k.kind]!) }] : []));
  // one reason for several actions is said once
  const reasons = [...new Set(unavailable.map((u) => u.why))].map((why) => ({ why, names: unavailable.filter((u) => u.why === why).map((u) => u.name) }));
  const allowed = missing.length === 0;
  // the agent's own words when it runs as one process (agent.rs `response_settings`)
  const needsHelper = Object.values(r?.unavailable ?? {}).some((why) => why?.includes('privilege_mode'));
  return (
    <ol className="host-locks">
      <Lock ok={data.host_actions} title={t('Switched on for this server')}>
        {data.host_actions ? null : (
          <p className="small">
            {can('settings:write') ? (
              <T text="Turn on “Let agents act on their computers” in <a>Settings, Remediation</a>." tags={{ a: (c) => <Link to="/settings?tab=remediation">{c}</Link> }} />
            ) : (
              t('An administrator of ILIOS turns it on in Settings, Remediation.')
            )}
          </p>
        )}
      </Lock>
      <Lock ok={allowed} title={t('Allowed on this computer')}>
        {allowed ? null : (
          <>
            <p className="small">
              {!r
                ? t('The agent says nothing about it: its version is too old, or its helper service is not running.')
                : r.enabled
                  ? t('The file allows some of the actions. Not allowed: {actions}.', { actions: listAnd(missing.map((k) => k.name)) })
                  : t('Nobody has allowed it there. ILIOS cannot do that from here: it takes an administrator at the computer.')}
            </p>
            <FileSteps os={os} helper={!r?.enabled || needsHelper} section={r?.enabled ? 'actions' : 'whole'} />
          </>
        )}
      </Lock>
      <Lock ok={allowed ? unavailable.length === 0 : null} title={t('The computer is able to do it')}>
        {reasons.map((x) => (
          <p className="small" key={x.why}>
            {t('Not possible: {actions}. The reason: {reason}.', { actions: listAnd(x.names), reason: x.why })}
          </p>
        ))}
        {allowed && needsHelper ? <FileSteps os={os} helper section={null} /> : null}
        {reasons.length && !needsHelper ? (
          <p className="small">
            <T text="After a repair, {command} on the computer says whether it works." values={{ command: <span className="mono">ilios-agent response check</span> }} />
          </p>
        ) : null}
      </Lock>
    </ol>
  );
}

function OrdersTable({ orders, rows }: { orders: readonly HostOrder[]; rows: readonly RemediationAction[] }) {
  const byId = new Map(rows.map((r) => [r.id, r]));
  const cols: Column<HostOrder>[] = [
    { id: 'when', header: t('Approved'), width: 120, nowrap: true, cell: (o) => <Time value={o.created_at} /> },
    {
      id: 'action',
      header: t('Action'),
      cell: (o) => {
        const why = o.remediation_id ? byId.get(o.remediation_id)?.rationale : null;
        return (
          <div style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
            <div>{actionPhrase({ action_type: `agent_${o.action}`, label: null, params: o.params })}</div>
            {why ? <div className="small muted">{t('Reason: {reason}', { reason: why })}</div> : null}
          </div>
        );
      },
    },
    { id: 'by', header: t('Approved by'), width: 130, cell: (o) => <span className="small">{o.approved_by ?? '—'}</span> },
    {
      id: 'state',
      header: t('Result'),
      cell: (o) => (
        <div className="stack-sm" style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
          <span>
            <Badge tone={orderTone(o)}>{orderWord(o)}</Badge>
          </span>
          <span className="small">{orderSentences(o).join(' ')}</span>
        </div>
      ),
    },
  ];
  return <DataTable columns={cols} rows={orders} rowKey={(o) => o.id} dense stackOnPhone pageSize={5} />;
}

export function HostActionsPanel({ agent, q }: { agent: Agent; q: HostQuery }) {
  const { can } = useAuth();
  const [isolating, setIsolating] = useState(false);
  const enabled = can('remediation:read') && agent.status !== 'revoked';
  // the reasons people gave, and the proposals nobody has decided yet
  const rem = useApiQuery<ListResponse<RemediationAction>>(enabled ? '/remediations' : null, { agent_id: agent.id, limit: 50 }, { refetchInterval: rowsInterval, placeholderData: undefined });
  if (!enabled || q.error?.status === 404) return null;
  const rows = asItems(rem.data).filter((r) => r.executor === 'agent');
  const waiting = rows.filter((r) => r.status === 'proposed');
  const title = (
    <span className="row" style={{ gap: 6 }}>
      <Wrench size={14} aria-hidden /> {t('Isolate this computer, stop a process')}
    </span>
  );
  const d = q.data;
  if (!d) return <Panel title={title}>{q.error ? <InlineError error={q.error} /> : <Skeleton rows={2} />}</Panel>;

  const isolated = isIsolated(d.isolation);
  const why = obstacle(d, 'agent_isolate_host');
  const usable = d.actions.filter((a) => a.possible).length;
  // locks explain a missing permission; a pending order, an update or a disabled agent passes by itself or is said elsewhere
  const locked = !d.host_actions || d.actions.some((a) => a.code === 'host_action_not_allowed' || a.code === 'host_action_unavailable');
  return (
    <Panel
      title={title}
      actions={
        can('remediation:propose') && !why ? (
          <Button size="sm" icon={<Unplug size={13} aria-hidden />} onClick={() => setIsolating(true)}>
            {isolated ? t('Isolate for longer') : t('Isolate this computer')}
          </Button>
        ) : null
      }
    >
      <div className="stack">
        {why ? (
          <p style={{ margin: 0 }}>
            {isolated ? t('A longer isolation is not possible now: {reason}', { reason: why }) : t('ILIOS cannot isolate this computer now: {reason}', { reason: why })}
          </p>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            {t('In an emergency you can cut this computer off from the network for some hours. A process is stopped from the event that shows it, under Events. Another person approves each action before it happens.')}
          </p>
        )}
        {!why && !agent.online ? (
          <p className="small" style={{ margin: 0 }}>{t('This computer is not connected right now. An approved order expires if the computer does not connect within 15 minutes.')}</p>
        ) : null}
        {waiting.map((r) => (
          <div key={r.id} className="banner banner-info status-banner" style={{ margin: 0 }}>
            <div className="grow">
              {t('Waiting for approval: {action}, proposed by {who}. Nothing has happened yet.', { action: actionPhrase(r), who: proposerPhrase(r) })}
            </div>
            <Link to={`/approvals?selected=${r.id}`}>{t('Open Approvals')}</Link>
          </div>
        ))}
        {locked ? (
          <Disclosure title={usable ? t('Some actions are not possible: what is missing') : t('What is missing and how to set it up')} id="host-locks">
            <HostLocks data={d} os={agent.os_family} />
          </Disclosure>
        ) : null}
        {d.orders.length ? (
          <div>
            <div className="section-title">{t('Latest orders')}</div>
            <OrdersTable orders={d.orders} rows={rows} />
          </div>
        ) : null}
      </div>
      {isolating ? <IsolateDialog agentId={agent.id} computer={nameOf(agent)} isolated={isolated} onClose={() => setIsolating(false)} /> : null}
    </Panel>
  );
}
