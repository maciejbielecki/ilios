// Modules, tab "Collection profiles": a ready-made choice of what computers report, with a preview before it applies.

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, asItems, type ApiError } from '../../api/client';
import { apiKey, useApiMutation, useApiQuery } from '../../api/hooks';
import type { CollectionProfile, ProfileAssignment, ProfileDiff, ProfileRequest } from '../../api/operations';
import type { ListResponse, ModuleCatalogEntry, ScopeType } from '../../api/types';
import { OsBadge, Time } from '../../components/badges';
import { ChoiceCards } from '../../components/ChoiceCards';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, Disclosure, InlineError, Panel } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { moduleName } from './dataSources';
import { assignedTo, byModule, changeWords, diffSentence, keptWords, NO_PROFILE, profileDescription, profileName } from './profileText';
import { ScopeBar } from './ScopeBar';
import { t, tn } from '../../i18n';
import { T } from '../../i18n/T';

const PATH = '/collection-profiles';

function DiffView({ diff, nameOf }: { diff: ProfileDiff; nameOf: (id: string) => string }) {
  const computers = (n: number) => (n < diff.agents_affected ? <span className="muted"> ({tn(n, '{n} computer', '{n} computers')})</span> : null);
  const head = (id: string) => <strong>{id === '' ? t('The agent itself') : nameOf(id)}</strong>;
  return (
    <div className="stack-sm" data-testid="profile-diff">
      <strong>{diffSentence(diff)}</strong>
      {diff.agents_with_own_profile > 0 ? (
        <p className="small" style={{ margin: 0 }}>
          {tn(diff.agents_with_own_profile, '{n} computer keeps the profile that was chosen for it or for its system.', '{n} computers keep the profile that was chosen for them or for their system.')}
        </p>
      ) : null}
      {diff.changes.length > 0 ? (
        <ul className="profile-changes">
          {byModule(diff.changes).map(([id, list]) => (
            <li key={id}>
              {head(id)}
              <ul>
                {list.map((c, i) => (
                  <li key={i}>
                    {changeWords(c)}
                    {c.os.length === 1 ? <> <OsBadge os={c.os[0]!} /></> : null}
                    {computers(c.agents)}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      ) : null}
      {diff.kept.length > 0 ? (
        <Disclosure title={t('Your own settings that stay')} count={diff.kept.length} defaultOpen>
          <p className="small muted" style={{ marginTop: 0 }}>{t('The profile wants something else here, but settings that somebody made by hand always win.')}</p>
          <ul className="profile-changes">
            {byModule(diff.kept).map(([id, list]) => (
              <li key={id}>
                {head(id)}
                <ul>
                  {list.map((k, i) => (
                    <li key={i}>
                      {keptWords(k)}
                      {computers(k.agents)}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        </Disclosure>
      ) : null}
    </div>
  );
}

function ProfileChooser({ scope, scopeId, profiles, assignments, canWrite, nameOf }: {
  scope: ScopeType;
  scopeId: string | null;
  profiles: CollectionProfile[];
  assignments: ProfileAssignment[];
  canWrite: boolean;
  nameOf: (id: string) => string;
}) {
  const toast = useToast();
  const now = assignedTo(assignments, scope, scopeId);
  const current = now?.profile ?? NO_PROFILE;
  const [chosen, setChosen] = useState<string | null>(null);
  const profile = chosen ?? current;
  const newer = now?.newer_version != null && profile === current;
  const wanted = profile !== current || newer;
  const body: ProfileRequest = { scope_type: scope, scope_id: scopeId, profile };
  const diffQ = useQuery<ProfileDiff, ApiError>({
    queryKey: apiKey(`${PATH}/diff`, { scope_type: scope, scope_id: scopeId ?? undefined, profile }),
    queryFn: () => api.post<ProfileDiff>(`${PATH}/diff`, body),
    enabled: wanted,
    staleTime: 0,
  });
  const apply = useApiMutation(() => api.put<ProfileDiff>(`${PATH}/assignments`, body), {
    invalidate: [PATH, '/module-configs', '/agent-policies', '/agents'],
    onSuccess: () => {
      setChosen(null);
      if (profile === NO_PROFILE) toast.success(t('Profile removed'), t('The computers take over the change at their next check-in.'));
      else toast.success(t('Profile applied'), t('The computers take over the change at their next check-in.'));
    },
  });
  return (
    <div className="stack">
      <ChoiceCards
        legend={t('Profile')}
        name="profile"
        value={profile}
        onChange={(v) => {
          apply.reset();
          setChosen(v);
        }}
        options={[...profiles.map((p) => ({ id: p.id, name: p.name, description: p.description })), { id: NO_PROFILE, name: undefined, description: undefined }].map((p) => ({
          value: p.id,
          label: p.id === current ? t('{name} (in use)', { name: profileName(p.id, p.name) }) : profileName(p.id, p.name),
          hint: profileDescription(p.id, p.description),
        }))}
      />
      {newer ? (
        <div className="banner banner-info" role="note">
          {t('This profile changed with a newer version of ILIOS. The computers keep the older one until you apply it again.')}
        </div>
      ) : null}
      {wanted ? (
        <Panel title={t('What changes')}>
          <div className="stack">
            <QueryState query={diffQ} skeletonRows={3}>{(d) => <DiffView diff={d} nameOf={nameOf} />}</QueryState>
            {apply.error ? <InlineError error={apply.error} /> : null}
            {canWrite ? (
              <div className="row">
                <Button variant="primary" disabled={!diffQ.data || diffQ.isFetching} loading={apply.isPending} onClick={() => apply.mutate()}>
                  {profile === NO_PROFILE ? t('Remove the profile') : t('Apply the profile')}
                </Button>
                <Button variant="ghost" disabled={chosen === null} onClick={() => setChosen(null)}>
                  {t('Cancel')}
                </Button>
              </div>
            ) : null}
          </div>
        </Panel>
      ) : (
        <p className="muted small" style={{ margin: 0 }}>{t('Choose another profile to see what it would change. Nothing is applied before you confirm.')}</p>
      )}
    </div>
  );
}

export function ProfilesTab({ canWrite }: { canWrite: boolean }) {
  const [u, setU] = useUrlState({ scope_type: 'global', scope_id: '' });
  const scope = (['global', 'system', 'agent'].includes(u.scope_type) ? u.scope_type : 'global') as ScopeType;
  const profilesQ = useApiQuery<ListResponse<CollectionProfile>>(PATH);
  const assignedQ = useApiQuery<ListResponse<ProfileAssignment>>(`${PATH}/assignments`);
  const catalogQ = useApiQuery<ListResponse<ModuleCatalogEntry>>('/module-catalog');
  const catalog = asItems(catalogQ.data);
  const nameOf = (id: string) => {
    const e = catalog.find((x) => (x.manifest?.id ?? x.id) === id);
    return moduleName(id, e?.manifest?.name ?? e?.name);
  };
  const profiles = asItems(profilesQ.data);
  const assignments = asItems(assignedQ.data);
  const cols: Column<ProfileAssignment>[] = [
    { id: 'scope', header: t('Applies to'), cell: (a) => (a.scope_type === 'global' ? t('All agents') : a.scope_type === 'system' ? t('System {name}', { name: a.scope_name ?? '—' }) : t('Agent {name}', { name: a.scope_name ?? '—' })) },
    {
      id: 'profile',
      header: t('Profile'),
      cell: (a) => (
        <span>
          {profileName(a.profile, profiles.find((p) => p.id === a.profile)?.name)}
          {a.newer_version != null ? <div className="small muted">{t('A newer version is available.')}</div> : null}
        </span>
      ),
    },
    { id: 'at', header: t('Applied'), width: 120, cell: (a) => <Time value={a.applied_at} /> },
    {
      id: 'show',
      header: '',
      width: 100,
      cell: (a) => (
        <Button size="sm" variant="ghost" onClick={() => setU({ scope_type: a.scope_type, scope_id: a.scope_id ?? '' })}>
          {t('Show')}
        </Button>
      ),
    },
  ];
  const ready = scope === 'global' || u.scope_id !== '';
  return (
    <div className="stack">
      <Panel title={t('Collection profiles')}>
        <div className="stack">
          <p className="muted small" style={{ margin: 0 }}>
            {t('A profile is a ready-made choice of what computers report. If one covers all agents and another one a system or an agent, only the narrower one counts there. Your own settings always win over a profile.')}
          </p>
          {canWrite ? null : (
            <p className="small" role="note" style={{ margin: 0 }}>
              <T text="Applying a profile needs the permission <span>modules:write</span>, which operators and administrators have. You can look at what it would change." tags={{ span: (c) => <span className="mono">{c}</span> }} />
            </p>
          )}
          <ScopeBar scopeType={scope} scopeId={u.scope_id} onChange={(s, id) => setU({ scope_type: s, scope_id: id })} />
          <QueryState query={profilesQ}>
            {() => (
              <QueryState query={assignedQ}>
                {() => (ready ? <ProfileChooser key={`${scope}:${u.scope_id}`} scope={scope} scopeId={scope === 'global' ? null : u.scope_id} profiles={profiles} assignments={assignments} canWrite={canWrite} nameOf={nameOf} /> : null)}
              </QueryState>
            )}
          </QueryState>
        </div>
      </Panel>
      {assignments.length > 0 ? (
        <Panel title={t('Profiles in use')} flush>
          <DataTable columns={cols} rows={assignments} rowKey={(a) => `${a.scope_type}:${a.scope_id ?? ''}`} stackOnPhone />
        </Panel>
      ) : null}
    </div>
  );
}
