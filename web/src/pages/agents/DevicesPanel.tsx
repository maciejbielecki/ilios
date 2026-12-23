// Agents page, tab Devices: routers, firewalls and other boxes that send their log by syslog. Without a listener it
// shows how to open one; with it the registered devices and the senders nobody has registered.

import { useState } from 'react';
import { Link } from 'react-router';
import { Pencil, Plus, Router, ScrollText, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import { useDevices, useUnknownSenders, type Device, type DeviceList, type Transport, type UnknownSender } from '../../api/intake';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { CodeBlock } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Disclosure, Drawer, EmptyState, KeyValue, Panel } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { t, tc, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';
import { DeviceForm, type DeviceStart } from './DeviceForm';
import { SystemLink } from './SystemLink';

const HOUR = 3600_000;

export type DeviceState = 'off' | 'silent' | 'losing' | 'waiting' | 'ok';

export function deviceState(d: Pick<Device, 'enabled' | 'silent' | 'last_message_at' | 'last_dropped_at'>, now = Date.now()): DeviceState {
  if (!d.enabled) return 'off';
  if (d.silent) return 'silent';
  if (d.last_dropped_at && now - Date.parse(d.last_dropped_at) < HOUR) return 'losing';
  return d.last_message_at ? 'ok' : 'waiting';
}

function StateBadge({ device }: { device: Device }) {
  switch (deviceState(device)) {
    case 'off':
      return <Badge tone="muted">{t('Switched off')}</Badge>;
    case 'silent':
      return <Badge tone="bad">{tc('device', 'Silent')}</Badge>;
    case 'losing':
      return <Badge tone="warn">{t('Too many messages')}</Badge>;
    case 'waiting':
      return <Badge tone="neutral">{t('Nothing received yet')}</Badge>;
    default:
      return <Badge tone="good">{t('Sending')}</Badge>;
  }
}

const PORT = /:(\d+)$/;

/** "UDP port 5514, TCP port 6514": what a device has to be told. */
export function listeningText(listeners: DeviceList['listeners']): string {
  return (Object.entries(listeners) as [Transport, { configured: string; listening: string | null }][])
    .filter(([, l]) => l.listening)
    .map(([proto, l]) => t('{protocol} port {port}', { protocol: proto.toUpperCase(), port: PORT.exec(l.listening ?? l.configured)?.[1] ?? l.configured }))
    .join(', ');
}

/** One sentence about the intake and the devices, worst news first. */
export function devicesSummary(d: DeviceList, now = Date.now()): { tone: 'ok' | 'warn' | 'bad' | 'neutral'; text: string } {
  const broken = Object.entries(d.listeners).filter(([, l]) => l?.error);
  if (broken.length) {
    const why = broken.map(([proto, l]) => `${proto.toUpperCase()} ${l?.configured}: ${tServer(l?.error ?? '')}`).join('; ');
    return { tone: 'bad', text: t('ILIOS cannot receive messages of devices ({why}).', { why }) };
  }
  const states = d.items.map((x) => deviceState(x, now));
  const count = (s: DeviceState) => states.filter((x) => x === s).length;
  const [silent, losing, waiting] = [count('silent'), count('losing'), count('waiting')];
  const parts = [t('ILIOS listens on {ports}.', { ports: listeningText(d.listeners) })];
  if (silent) parts.push(tn(silent, '{n} device is silent.', '{n} devices are silent.'));
  if (losing) parts.push(tn(losing, '{n} device sent more than it may, so messages were dropped in the last hour.', '{n} devices sent more than they may, so messages were dropped in the last hour.'));
  if (waiting) parts.push(tn(waiting, '{n} device has not sent anything yet.', '{n} devices have not sent anything yet.'));
  if (!silent && !losing && !waiting && count('ok')) parts.push(tn(count('ok'), '{n} device sends its log.', '{n} devices send their log.'));
  return { tone: silent ? 'bad' : losing ? 'warn' : count('ok') ? 'ok' : 'neutral', text: parts.join(' ') };
}

function SetupSteps() {
  return (
    <ol className="how-steps">
      <li>
        <T
          text="On the computer that runs ILIOS open <file>server.toml</file> (Linux: <a>/etc/ilios</a>, Windows: <b>C:\ProgramData\ILIOS\server</b>) as administrator and add these lines:"
          tags={{ file: (c) => <span className="mono">{c}</span>, a: (c) => <span className="mono">{c}</span>, b: (c) => <span className="mono">{c}</span> }}
        />
        <CodeBlock copy>{'[syslog]\nudp_bind = "0.0.0.0:5514"'}</CodeBlock>
        <span className="small muted">
          <T text="If the device can send over TCP or TLS, prefer <a>tcp_bind</a> or <b>tls_bind</b>: such a sender is harder to forge." tags={{ a: (c) => <span className="mono">{c}</span>, b: (c) => <span className="mono">{c}</span> }} />
        </span>
      </li>
      <li>
        {t('Restart the ILIOS server. Linux:')}
        <CodeBlock copy>sudo systemctl restart ilios-server</CodeBlock>
        {t('Windows, in PowerShell as administrator:')}
        <CodeBlock copy>Restart-Service ilios-server</CodeBlock>
      </li>
      <li>{t('Allow port 5514 (UDP) in the firewall of this computer, but only for your own network. Never open it to the internet.')}</li>
      <li>{t('In the settings of the router, firewall or NAS look for “syslog” or “remote log” and enter the address of this server and port 5514.')}</li>
      <li>{t('Come back here. The device appears as an unknown sender; register it with one click.')}</li>
    </ol>
  );
}

function UnknownPanel({ onRegister }: { onRegister: (s: UnknownSender) => void }) {
  const q = useUnknownSenders(true);
  if (!q.data) return q.error ? <Panel title={t('Unknown senders')}><QueryState query={q}>{() => null}</QueryState></Panel> : null;
  const { items } = q.data;
  if (items.length === 0) return null;
  return (
    <Panel title={t('Unknown senders')} flush>
      <p className="panel-lead">
        {t('These addresses send messages, but nobody has registered them, so ILIOS drops the messages. Register only what you recognise. Name and message come from the sender and can be made up.')}
      </p>
      <DataTable<UnknownSender>
        rows={items}
        rowKey={(s) => `${s.transport} ${s.address}`}
        caption={t('Unknown senders')}
        columns={[
          { id: 'address', header: t('Address'), nowrap: true, cell: (s) => <span className="mono">{s.address}</span> },
          { id: 'name', header: t('Calls itself'), hideBelow: 'md', maxWidth: 200, cell: (s) => s.hostname || <span className="muted">—</span> },
          { id: 'sample', header: t('First message'), grow: true, hideBelow: 'sm', cell: (s) => <span className="mono small truncate" title={s.sample}>{s.sample || '—'}</span> },
          { id: 'count', header: t('Messages'), align: 'right', width: 100, hideBelow: 'sm', cell: (s) => formatNumber(s.messages) },
          { id: 'seen', header: t('Last seen'), width: 120, hideBelow: 'md', cell: (s) => <Time value={s.last_seen} /> },
          {
            id: 'do',
            header: <span className="sr-only">{t('Actions')}</span>,
            width: 120,
            align: 'right',
            cell: (s) => (
              <Button size="sm" onClick={() => onRegister(s)}>
                {t('Register')} <span className="sr-only">{s.address}</span>
              </Button>
            ),
          },
        ]}
      />
    </Panel>
  );
}

function DeviceDrawer({ device, canWrite, onClose, onEdit }: { device: Device; canWrite: boolean; onClose: () => void; onEdit: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const remove = useApiMutation(() => api.del(`/devices/${device.id}`), {
    invalidate: ['/devices', '/systems'],
    onSuccess: () => {
      toast.success(t('Device removed'));
      onClose();
    },
    onError: (e) => toast.error(t('Could not remove the device'), errorMessage(e)),
  });
  const state = deviceState(device);
  return (
    <Drawer open onOpenChange={(o) => (o ? undefined : onClose())} title={device.name}>
      <div className="stack">
        {state === 'silent' ? <Summary tone="bad">{t('This device has been silent for longer than you allowed. Check that it is on, that its log still goes to this server and that no firewall is in between.')}</Summary> : null}
        {state === 'losing' ? <Summary tone="warn">{t('This device sends more than its limit, so ILIOS drops the rest. Let the device log less, or raise the limit.')}</Summary> : null}
        {state === 'waiting' ? <Summary>{t('Nothing has arrived yet. Check the address above, and that the device sends its log to this server.')}</Summary> : null}
        <KeyValue
          items={[
            [t('State'), <StateBadge device={device} />],
            [t('Address'), <span className="mono">{device.address}</span>],
            [t('System'), <SystemLink id={device.system_id} name={device.system_name} />],
            [t('Description'), device.description || null],
            [t('Last message'), device.last_message_at ? <Time value={device.last_message_at} /> : null],
            [t('Received since the server started'), formatNumber(device.received)],
            [t('Dropped, over the limit'), device.dropped ? <>{formatNumber(device.dropped)} (<Time value={device.last_dropped_at} />)</> : formatNumber(0)],
            [t('Most messages per minute'), formatNumber(device.max_per_minute)],
            [t('Told when silent'), device.silence_minutes === null ? t('No') : tn(device.silence_minutes, 'after {n} minute', 'after {n} minutes')],
          ]}
        />
        <div className="row">
          {can('events:read') ? (
            <Link className="btn" to={`/logs?agent=${encodeURIComponent(device.id)}`}>
              <ScrollText size={14} aria-hidden /> <span>{t('Show its events')}</span>
            </Link>
          ) : null}
          {canWrite ? (
            <>
              <Button icon={<Pencil size={14} />} onClick={onEdit}>{t('Edit')}</Button>
              <ConfirmButton
                icon={<Trash2 size={14} />}
                title={t('Remove {name}?', { name: device.name })}
                message={t('ILIOS drops its messages from then on. Events and incidents that exist already stay.')}
                confirmLabel={t('Remove')}
                onConfirm={() => remove.mutateAsync()}
              >
                {t('Remove')}
              </ConfirmButton>
            </>
          ) : null}
        </div>
      </div>
    </Drawer>
  );
}

export function DevicesPanel() {
  const { can } = useAuth();
  const canWrite = can('agents:write');
  const q = useDevices();
  // `device`: the id of the open one, or `new` for the form
  const [f, setF] = useUrlState({ device: '' });
  const [start, setStart] = useState<DeviceStart>({});
  const [editing, setEditing] = useState(false);
  const close = () => {
    setEditing(false);
    setStart({});
    setF({ device: '' });
  };

  return (
    <QueryState query={q}>
      {(d) => {
        const off = Object.keys(d.listeners).length === 0;
        const open = d.items.find((x) => x.id === f.device);
        const sm = devicesSummary(d);
        return (
          <div className="stack">
            {off && d.items.length ? <Summary tone="warn">{t('ILIOS does not receive messages of devices: no port is open for them in server.toml.')}</Summary> : null}
            {!off ? <Summary tone={sm.tone}>{sm.text}</Summary> : null}
            {off ? (
              d.items.length ? (
                <Disclosure title={t('How to receive the log of a device')}><SetupSteps /></Disclosure>
              ) : (
                <Panel title={t('Receive the log of routers, firewalls and NAS boxes')}>
                  <p className="settings-prose">
                    {t('Devices on which no agent can be installed can send their log to ILIOS (syslog). Their messages are then checked by the same rules as the events of agents. This is off now; these steps switch it on:')}
                  </p>
                  <SetupSteps />
                </Panel>
              )
            ) : null}
            {canWrite && !off ? (
              <UnknownPanel
                onRegister={(s) => {
                  setStart({ address: s.address, name: s.hostname });
                  setF({ device: 'new' });
                }}
              />
            ) : null}
            {!off || d.items.length ? (
              <Panel title={t('Registered devices')} flush>
                {d.items.length === 0 ? (
                  <EmptyState icon={<Router size={24} aria-hidden />} title={t('No device registered yet')}>
                    {canWrite
                      ? t('Let a router, firewall or NAS send its log to this server ({ports}). It then appears here as an unknown sender, and you register it with one click.', { ports: listeningText(d.listeners) })
                      : t('Somebody with the role operator or administrator can register one.')}
                  </EmptyState>
                ) : (
                  <DataTable<Device>
                    rows={d.items}
                    rowKey={(x) => x.id}
                    onRowClick={(x) => setF({ device: x.id })}
                    defaultSort={{ key: 'name', dir: 'asc' }}
                    caption={t('Registered devices')}
                    columns={[
                      {
                        id: 'name',
                        header: t('Name'),
                        grow: true,
                        sortValue: (x) => x.name.toLowerCase(),
                        cell: (x) => (
                          <div style={{ minWidth: 0 }}>
                            <strong className="truncate">{x.name}</strong>
                            <span className="mono faint small truncate">{x.address}</span>
                          </div>
                        ),
                      },
                      { id: 'state', header: t('State'), width: 170, sortValue: (x) => deviceState(x), cell: (x) => <StateBadge device={x} /> },
                      { id: 'system', header: t('System'), hideBelow: 'md', maxWidth: 240, sortValue: (x) => x.system_name, cell: (x) => <span onClick={(e) => e.stopPropagation()}><SystemLink id={x.system_id} name={x.system_name} /></span> },
                      { id: 'last', header: t('Last message'), width: 130, hideBelow: 'sm', sortValue: (x) => x.last_message_at ?? '', cell: (x) => <Time value={x.last_message_at} /> },
                      { id: 'received', header: t('Received'), align: 'right', width: 110, hideBelow: 'lg', sortValue: (x) => x.received, cell: (x) => formatNumber(x.received) },
                      { id: 'dropped', header: t('Dropped'), align: 'right', width: 110, hideBelow: 'lg', sortValue: (x) => x.dropped, cell: (x) => (x.dropped ? <span style={{ color: 'var(--warn)' }}>{formatNumber(x.dropped)}</span> : formatNumber(0)) },
                    ]}
                  />
                )}
              </Panel>
            ) : null}
            {d.items.length ? (
              <p className="small muted settings-prose">
                {t('Treat events of devices as hints. Over UDP anybody in the network can send messages under the address of a registered device, so nothing automatic follows from them.')}
              </p>
            ) : null}
            {open && !editing ? <DeviceDrawer device={open} canWrite={canWrite} onClose={close} onEdit={() => setEditing(true)} /> : null}
            {canWrite && open && editing ? <DeviceForm device={open} onClose={() => setEditing(false)} /> : null}
            {canWrite && f.device === 'new' ? <DeviceForm device={null} start={start} onClose={close} /> : null}
          </div>
        );
      }}
    </QueryState>
  );
}

/** Button in the page header while the tab is open. */
export function AddDeviceButton() {
  const [, setF] = useUrlState({ device: '' });
  return (
    <Button variant="primary" icon={<Plus size={14} />} onClick={() => setF({ device: 'new' })}>
      {t('Add device')}
    </Button>
  );
}
