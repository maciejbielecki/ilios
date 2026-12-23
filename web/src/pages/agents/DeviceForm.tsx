// Register a device that sends its log by syslog, or change one.

import { useState, type FormEvent } from 'react';
import { api, ApiError } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { Device } from '../../api/intake';
import { SystemSelect } from '../../components/filters';
import { useToast } from '../../components/Toasts';
import { Button, Checkbox, Disclosure, Field, InlineError, Input, Modal, Switch } from '../../components/ui';
import { t, tServer } from '../../i18n';

export interface DeviceStart {
  name?: string;
  address?: string;
}

/** Longer than most devices stay quiet, short enough to notice a cut line within the day. */
const SILENCE_DEFAULT = 720;

export function DeviceForm({ device, start, onClose }: { device: Device | null; start?: DeviceStart; onClose: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(device?.name ?? start?.name ?? '');
  const [address, setAddress] = useState(device?.address ?? start?.address ?? '');
  const [systemId, setSystemId] = useState(device?.system_id ?? '');
  const [description, setDescription] = useState(device?.description ?? '');
  const [watch, setWatch] = useState(device?.silence_minutes != null);
  const [minutes, setMinutes] = useState(String(device?.silence_minutes ?? SILENCE_DEFAULT));
  const [perMinute, setPerMinute] = useState(String(device?.max_per_minute ?? 6000));
  const [enabled, setEnabled] = useState(device?.enabled ?? true);

  const save = useApiMutation(
    () => {
      const body = {
        name: name.trim(),
        address: address.trim(),
        system_id: systemId,
        description: description.trim(),
        silence_minutes: watch ? Number(minutes) : null,
        max_per_minute: Number(perMinute),
      };
      return device ? api.patch<Device>(`/devices/${device.id}`, { ...body, enabled }) : api.post<Device>('/devices', body);
    },
    {
      invalidate: ['/devices', '/systems'],
      onSuccess: () => {
        toast.success(device ? t('Device saved') : t('Device registered'), device ? undefined : t('Its next message becomes an event.'));
        onClose();
      },
    },
  );
  const fields = save.error instanceof ApiError ? save.error.fieldErrors() : {};
  const wrong = (f: string) => (fields[f] ? tServer(fields[f]) : null);
  const known = ['name', 'address', 'system_id', 'description', 'silence_minutes', 'max_per_minute'].some((f) => fields[f]);
  const hidden = !!fields.max_per_minute || !!fields.description;
  const number = (v: string) => /^\d+$/.test(v.trim());
  const numberError = (v: string) => (number(v) ? null : t('Enter a number.'));
  const ready = !!name.trim() && !!address.trim() && !!systemId && (!watch || number(minutes)) && number(perMinute);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (ready && !save.isPending) save.mutate();
  };

  return (
    <Modal
      open
      onOpenChange={(o) => (o ? undefined : onClose())}
      title={device ? t('Edit {name}', { name: device.name }) : t('Register a device')}
      description={device ? undefined : t('ILIOS takes messages only from devices that are registered here.')}
      footer={
        <>
          <Button onClick={onClose}>{t('Cancel')}</Button>
          <Button variant="primary" type="submit" form="device-form" disabled={!ready} loading={save.isPending}>
            {device ? t('Save') : t('Register')}
          </Button>
        </>
      }
    >
      <form id="device-form" className="stack" onSubmit={submit}>
        <Field label={t('Name')} htmlFor="dev-name" required error={wrong('name')}>
          <Input id="dev-name" value={name} maxLength={128} placeholder={t('e.g. office router')} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field
          label={t('Address of the device')}
          htmlFor="dev-address"
          required
          error={wrong('address')}
          hint={t('The IP address its messages come from, for example 192.168.1.1. A network such as 192.168.5.0/24 works too; all its senders then count as one device.')}
        >
          <Input id="dev-address" mono value={address} onChange={(e) => setAddress(e.target.value)} />
        </Field>
        <Field label={t('System')} htmlFor="dev-system" required error={wrong('system_id')} hint={t('The group it belongs to. Incidents and notifications are sorted by it.')}>
          <SystemSelect id="dev-system" required value={systemId} onChange={setSystemId} />
        </Field>
        <Checkbox checked={watch} onChange={setWatch} label={t('Tell me when it goes silent')} />
        {watch ? (
          <Field
            label={t('Silent after (minutes)')}
            htmlFor="dev-silence"
            error={numberError(minutes) ?? wrong('silence_minutes')}
            hint={t('Choose a time in which this device always writes something, from 5 minutes to 7 days (10080). The message goes to everybody who is told about agents that are offline.')}
          >
            <Input id="dev-silence" inputMode="numeric" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
          </Field>
        ) : null}
        {/* a refused field inside opens it */}
        <Disclosure key={String(hidden)} title={t('More settings')} id="device-more" defaultOpen={hidden}>
          <div className="stack">
            <Field label={t('Description')} htmlFor="dev-description" error={wrong('description')}>
              <Input id="dev-description" value={description} onChange={(e) => setDescription(e.target.value)} />
            </Field>
            <Field label={t('Most messages per minute')} htmlFor="dev-limit" error={numberError(perMinute) ?? wrong('max_per_minute')} hint={t('What exceeds it is dropped and counted, so that one device cannot flood ILIOS.')}>
              <Input id="dev-limit" inputMode="numeric" value={perMinute} onChange={(e) => setPerMinute(e.target.value)} />
            </Field>
          </div>
        </Disclosure>
        {device ? <Switch checked={enabled} onChange={setEnabled} label={t('Accept messages from this device')} /> : null}
        {save.error && !known ? <InlineError error={save.error} /> : null}
      </form>
    </Modal>
  );
}
