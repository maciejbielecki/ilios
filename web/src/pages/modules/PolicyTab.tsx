// Modules, tab "Privacy & agent policy".

import { useEffect, useRef, useState } from 'react';
import { Save } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Agent, AgentPolicy, ListResponse, ScopeType, SystemRecord } from '../../api/types';
import { Time } from '../../components/badges';
import { InSummarySlot } from './SummarySlot';
import { Summary } from '../../components/Summary';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, Disclosure, Field, InlineError, Input, Panel, Select, Textarea } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { LAYER_NOTE, ScopeBar } from './ScopeBar';
import { type AppliedProfiles, countingProfile, useAppliedProfiles } from './layers';
import { scopeLabel } from './levels';
import { profileName } from './profileText';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

type Tri = '' | 'true' | 'false';

interface PolicyFormState {
  heartbeat_interval_secs: string;
  batch_max_events: string;
  batch_max_delay_ms: string;
  buffer_max_mb: string;
  collect_cmdline: Tri;
  collect_raw: Tri;
  collect_usernames: Tri;
  redact_patterns: string;
  max_field_len: string;
}

function policyToForm(p: AgentPolicy['policy'] | undefined): PolicyFormState {
  const pr = (p?.privacy ?? {}) as Partial<NonNullable<AgentPolicy['policy']['privacy']>>;
  const tri = (b: boolean | undefined): Tri => (b === undefined ? '' : b ? 'true' : 'false');
  const s = (n: number | undefined) => (n === undefined || n === null ? '' : String(n));
  return {
    heartbeat_interval_secs: s(p?.heartbeat_interval_secs),
    batch_max_events: s(p?.batch_max_events),
    batch_max_delay_ms: s(p?.batch_max_delay_ms),
    buffer_max_mb: s(p?.buffer_max_mb),
    collect_cmdline: tri(pr.collect_cmdline),
    collect_raw: tri(pr.collect_raw),
    collect_usernames: tri(pr.collect_usernames),
    redact_patterns: (pr.redact_patterns ?? []).join('\n'),
    max_field_len: s(pr.max_field_len),
  };
}

function formToPolicy(f: PolicyFormState): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const num = (k: keyof PolicyFormState, target: Record<string, unknown>, name: string) => {
    if (f[k] !== '') target[name] = Number(f[k]);
  };
  num('heartbeat_interval_secs', out, 'heartbeat_interval_secs');
  num('batch_max_events', out, 'batch_max_events');
  num('batch_max_delay_ms', out, 'batch_max_delay_ms');
  num('buffer_max_mb', out, 'buffer_max_mb');
  const privacy: Record<string, unknown> = {};
  for (const k of ['collect_cmdline', 'collect_raw', 'collect_usernames'] as const) if (f[k] !== '') privacy[k] = f[k] === 'true';
  const pats = f.redact_patterns.split('\n').map((s) => s.trim()).filter(Boolean);
  if (pats.length) privacy.redact_patterns = pats;
  num('max_field_len', privacy, 'max_field_len');
  if (Object.keys(privacy).length) out.privacy = privacy;
  return out;
}

function triOptions(inherited?: string) {
  return [
    { value: '', label: inherited ? t('Inherit (currently: {inherited})', { inherited }) : t('Inherit') },
    { value: 'true', label: t('Yes') },
    { value: 'false', label: t('No') },
  ];
}

/** What `from` says when no level sets the key. */
const BUILTIN = t('the built-in default');

/** Built-in values of the privacy policy (crates/ilios-core/src/agent.rs) used when no level sets a key. */
const BUILTIN_PRIVACY: Record<string, boolean | number> = { collect_cmdline: true, collect_raw: false, collect_usernames: true, max_field_len: 8192 };

/**
 * What an empty ("inherit") field resolves to: the nearest broader level that sets the key, then the collection
 * profile, else the built-in default.
 * `value` is undefined when nothing is known (no broader level and no documented default).
 */
export function inheritedPolicyValue(
  key: string,
  section: 'privacy' | 'top',
  scopeType: ScopeType,
  scopeId: string | null,
  policies: AgentPolicy[],
  agents: Agent[],
  systems: SystemRecord[],
  applied?: AppliedProfiles,
): { value: boolean | number | undefined; from: string } {
  const sysId = scopeType === 'agent' ? (agents.find((a) => a.id === scopeId)?.system_id ?? null) : scopeType === 'system' ? scopeId : null;
  const levels: { t: ScopeType; id: string | null; from: string }[] = [];
  if (scopeType === 'agent' && sysId) levels.push({ t: 'system', id: sysId, from: systems.find((x) => x.id === sysId)?.name ?? t('its system') });
  if (scopeType !== 'global') levels.push({ t: 'global', id: null, from: t('all agents') });
  for (const l of levels) {
    const p = policies.find((x) => x.scope_type === l.t && (l.t === 'global' ? !x.scope_id : x.scope_id === l.id));
    const src = (section === 'privacy' ? (p?.policy?.privacy as Record<string, unknown> | undefined) : (p?.policy as Record<string, unknown> | undefined)) ?? {};
    const v = src[key];
    if (typeof v === 'boolean' || typeof v === 'number') return { value: v, from: l.from };
  }
  const profile = countingProfile(scopeType, scopeId, agents, applied);
  const set = ((section === 'privacy' ? profile?.policy.privacy : profile?.policy) as Record<string, unknown> | undefined)?.[key];
  if (profile && (typeof set === 'boolean' || typeof set === 'number')) return { value: set, from: t('profile {name}', { name: profileName(profile.id, profile.name) }) };
  return { value: section === 'privacy' ? BUILTIN_PRIVACY[key] : undefined, from: BUILTIN };
}

function AgentPolicyEditor({ scopeType, scopeId, canWrite }: { scopeType: ScopeType; scopeId: string | null; canWrite: boolean }) {
  const toast = useToast();
  const disabledScope = scopeType !== 'global' && !scopeId;
  const q = useApiQuery<ListResponse<AgentPolicy>>(disabledScope ? null : '/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? undefined : scopeId ?? undefined });
  const current = asItems(q.data).find((p) => p.scope_type === scopeType && (scopeType === 'global' ? !p.scope_id : p.scope_id === scopeId));
  const allPolQ = useApiQuery<ListResponse<AgentPolicy>>(disabledScope ? null : '/agent-policies', { limit: 500 });
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  const applied = useAppliedProfiles().data;
  const [f, setF] = useState<PolicyFormState>(() => policyToForm(current?.policy));
  const k = `${scopeType}|${scopeId}|${current?.id ?? ''}|${current?.updated_at ?? ''}`;
  const lastK = useRef(k);
  useEffect(() => {
    if (lastK.current !== k) {
      lastK.current = k;
      setF(policyToForm(current?.policy));
    }
  }, [k, current]);
  const save = useApiMutation(
    () => api.put('/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? null : scopeId, policy: formToPolicy(f) }),
    {
      invalidate: ['/agent-policies', '/agents'],
      onSuccess: () => toast.success(t('Privacy & agent policy saved')),
    },
  );
  const fe: Record<string, string> = {};
  if (save.error) for (const [key, v] of Object.entries(save.error.fieldErrors())) fe[key.replace(/^policy\./, '').replace(/^privacy\./, '')] = v;

  if (disabledScope) return <div className="banner banner-info">{scopeType === 'system' ? t('Choose a system above to edit its privacy and agent policy.') : t('Choose an agent above to edit its privacy and agent policy.')}</div>;
  const dis = !canWrite;
  const inh = (key: string, section: 'privacy' | 'top') =>
    inheritedPolicyValue(key, section, scopeType, scopeId, asItems(allPolQ.data), asItems(agQ.data), asItems(sysQ.data), applied);
  const triInherit = (key: string) => {
    const r = inh(key, 'privacy');
    if (typeof r.value !== 'boolean') return undefined;
    const value = r.value ? t('Yes') : t('No');
    return r.from === BUILTIN ? t('{value}, built-in default', { value }) : t('{value}, from {from}', { value, from: r.from });
  };
  const numHint = (key: string, section: 'privacy' | 'top') => {
    const r = inh(key, section);
    if (typeof r.value !== 'number') return t('Leave empty to inherit');
    return r.from === BUILTIN
      ? t('Leave empty to inherit (currently {value}, built-in default)', { value: r.value })
      : t('Leave empty to inherit (currently {value}, from {from})', { value: r.value, from: r.from });
  };
  const numField = (key: keyof PolicyFormState, label: string, hint?: string) => (
    <Field label={label} htmlFor={`ap-${key}`} hint={hint ?? numHint(key, key === 'max_field_len' ? 'privacy' : 'top')} error={fe[key]}>
      <Input id={`ap-${key}`} mono type="number" min={0} disabled={dis} value={f[key]} onChange={(e) => setF({ ...f, [key]: e.target.value })} />
    </Field>
  );
  const advancedKeys: (keyof PolicyFormState)[] = ['heartbeat_interval_secs', 'batch_max_events', 'batch_max_delay_ms', 'buffer_max_mb'];
  const advancedBusy = advancedKeys.some((k) => f[k] !== '' || fe[k]);
  return (
    <QueryState query={q} skeletonRows={4}>
      {() => (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <p className="small muted" style={{ margin: 0 }}>
            {t('Choose what the agents collect and send. Empty fields inherit the value from the broader level.')}
            {' '}
            {current ? (
              <T text="Last changed {time}." values={{ time: <Time value={current.updated_at} /> }} />
            ) : (
              t('Nothing has been customised here yet.')
            )}
          </p>
          <div className="section-title">{t('What is collected (enforced on the host)')}</div>
          <div className="form-grid">
            <Field label={t('Collect command lines')} htmlFor="ap-cmd" hint={t('Full command lines of started processes. They can contain secrets.')}>
              <Select id="ap-cmd" disabled={dis} value={f.collect_cmdline} onChange={(e) => setF({ ...f, collect_cmdline: e.target.value as Tri })} options={triOptions(triInherit('collect_cmdline'))} />
            </Field>
            <Field label={t('Collect user names')} htmlFor="ap-users" hint={t('When off, user names are replaced by a stable salted hash.')}>
              <Select id="ap-users" disabled={dis} value={f.collect_usernames} onChange={(e) => setF({ ...f, collect_usernames: e.target.value as Tri })} options={triOptions(triInherit('collect_usernames'))} />
            </Field>
            <Field label={t('Collect raw records')} htmlFor="ap-raw" hint={t('The untouched operating-system record next to each event. Larger, and may hold more personal data.')}>
              <Select id="ap-raw" disabled={dis} value={f.collect_raw} onChange={(e) => setF({ ...f, collect_raw: e.target.value as Tri })} options={triOptions(triInherit('collect_raw'))} />
            </Field>
            {numField('max_field_len', t('Longest text kept per field (characters)'))}
            <Field label={t('Redaction patterns')} htmlFor="ap-redact" className="full" hint={t('One regular expression per line, case-insensitive. Matching text is blanked before it leaves the host. Empty = inherited (by default passwords, tokens and URL credentials).')} error={fe.redact_patterns}>
              <Textarea id="ap-redact" mono rows={4} disabled={dis} value={f.redact_patterns} onChange={(e) => setF({ ...f, redact_patterns: e.target.value })} />
            </Field>
          </div>
          <Disclosure key={advancedBusy ? 'adv-open' : 'adv'} title={t('Advanced')} id="ap-advanced" defaultOpen={advancedBusy}>
            <p className="small muted" style={{ marginTop: 0 }}>{t('Transport tuning. The defaults suit most installations.')}</p>
            <div className="form-grid">
              {numField('heartbeat_interval_secs', t('Heartbeat interval (seconds)'))}
              {numField('batch_max_events', t('Events per batch (maximum)'))}
              {numField('batch_max_delay_ms', t('Batch delay (maximum, ms)'))}
              {numField('buffer_max_mb', t('Local buffer limit (MiB)'))}
            </div>
          </Disclosure>
          <InlineError error={save.error && Object.keys(fe).length === 0 ? save.error : null} />
          {canWrite ? (
            <div className="form-actions">
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                {t('Save privacy & agent policy')}
              </Button>
            </div>
          ) : null}
        </form>
      )}
    </QueryState>
  );
}

/** Privacy and agent runtime policy, at the same levels as the module settings. */
export function PolicyTab({ canWrite }: { canWrite: boolean }) {
  const [u, setU] = useUrlState({ scope_type: 'global', scope_id: '' });
  const scopeType = (['global', 'system', 'agent'].includes(u.scope_type) ? u.scope_type : 'global') as ScopeType;
  const scopeId = scopeType === 'global' ? null : u.scope_id || null;
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  return (
    <div className="stack">
      <InSummarySlot>
        <Summary tone="neutral">{t('These settings decide what agents may collect and send: command lines, user names, raw records and what is redacted. They apply to the level you choose below.')}</Summary>
      </InSummarySlot>
      <Panel>
        <div className="stack-sm">
          <ScopeBar scopeType={scopeType} scopeId={u.scope_id} onChange={(scope, id) => setU({ scope_type: scope, scope_id: id })} />
          <p className="layer-note">{LAYER_NOTE}</p>
        </div>
      </Panel>
      <Panel title={t('Privacy & agent policy — {level}', { level: scopeLabel(scopeType, scopeId, asItems(sysQ.data), asItems(agQ.data)) })}>
        <AgentPolicyEditor scopeType={scopeType} scopeId={scopeId} canWrite={canWrite} />
      </Panel>
    </div>
  );
}
