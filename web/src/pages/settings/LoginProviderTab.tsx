// Settings, Login provider: sign-in through OpenID Connect. The order of the form is the order of the work:
// create the application at the provider, copy its details here, say who may come in with which role.

import { useState } from 'react';
import { Link } from 'react-router';
import { Plus, Trash2 } from 'lucide-react';
import { api, ApiError, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { WEB_ADDRESS_SETTING, type AutoCreate, type LoginProvider, type RoleRule } from '../../api/login';
import type { Role } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Button, Checkbox, ConfirmButton, CopyButton, Field, IconButton, InlineError, Input, Panel, Select, Switch, Textarea } from '../../components/ui';
import { roleName } from '../../lib/roles';
import { t, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';
import { useUnsavedGuard } from '../rules/ruleUnsavedGuard';

type Kind = 'entra' | 'keycloak' | 'google' | 'other';
const ROLES: Role[] = ['viewer', 'analyst', 'operator', 'admin'];
const GOOGLE = 'https://accounts.google.com';

interface Draft {
  enabled: boolean;
  name: string;
  issuer: string;
  client_id: string;
  /** null = keep the stored one */
  client_secret: string | null;
  ca_pem: string;
  scopes: string;
  groups_claim: string;
  role_mapping: RoleRule[];
  auto_create: AutoCreate;
  trusted_mfa: string;
  password_for_linked: boolean;
}

function toDraft(p: LoginProvider): Draft {
  return {
    enabled: p.enabled ?? false,
    name: p.name ?? '',
    issuer: p.issuer ?? '',
    client_id: p.client_id ?? '',
    client_secret: p.has_client_secret ? null : '',
    ca_pem: p.ca_pem ?? '',
    scopes: p.scopes ?? 'openid profile email',
    groups_claim: p.groups_claim ?? 'groups',
    role_mapping: p.role_mapping ?? [],
    auto_create: p.auto_create ?? 'off',
    trusted_mfa: (p.trusted_mfa ?? []).join(' '),
    password_for_linked: p.password_for_linked ?? true,
  };
}

/** The provider replaces everything it is sent, so every field goes along; a secret only when it was typed. */
export function toBody(d: Draft): Record<string, unknown> {
  const { client_secret, ...rest } = d;
  return {
    ...rest,
    name: d.name.trim(),
    issuer: d.issuer.trim(),
    client_id: d.client_id.trim(),
    ...(client_secret === null ? {} : { client_secret }),
    ca_pem: d.ca_pem.trim() || null,
    scopes: d.scopes.trim(),
    groups_claim: d.groups_claim.trim(),
    role_mapping: d.role_mapping.map((r) => ({ group: r.group.trim(), role: r.role })).filter((r) => r.group),
    trusted_mfa: d.trusted_mfa.split(/[\s,]+/).filter(Boolean),
  };
}

export function kindOf(issuer: string): Kind {
  if (/^https:\/\/(login\.microsoftonline\.com|sts\.windows\.net)\//i.test(issuer)) return 'entra';
  if (issuer.startsWith(GOOGLE)) return 'google';
  return /\/realms\//.test(issuer) ? 'keycloak' : 'other';
}

const bold = { b: (c: React.ReactNode) => <strong>{c}</strong>, span: (c: React.ReactNode) => <span className="mono">{c}</span> };

function Steps({ kind }: { kind: Kind }) {
  switch (kind) {
    case 'entra':
      return (
        <ol className="how-steps">
          <li><T text="In the Entra admin center open <b>App registrations</b> and choose <b>New registration</b>. As redirect URI choose the type <b>Web</b> and enter the callback address above." tags={bold} /></li>
          <li><T text="From the overview of the application copy the <b>Application (client) ID</b> and the <b>Directory (tenant) ID</b>. The address of the provider is <span>https://login.microsoftonline.com/TENANT-ID/v2.0</span>, with your tenant ID in it." tags={bold} /></li>
          <li><T text="Under <b>Certificates & secrets</b> create a client secret and copy its value at once. Note when it expires: enter a new one here before that day." tags={bold} /></li>
          <li><T text="For roles from groups: under <b>Token configuration</b> add a groups claim. Entra sends the object ID of a group, not its name, so enter the object ID below." tags={bold} /></li>
          <li><T text="There, add the optional claim <span>auth_time</span> to the ID token as well. Without it a new sign-in at Entra cannot confirm sensitive changes in ILIOS." tags={bold} /></li>
        </ol>
      );
    case 'keycloak':
      return (
        <ol className="how-steps">
          <li><T text="In your realm open <b>Clients</b> and choose <b>Create client</b>, type <b>OpenID Connect</b>. Turn on <b>Client authentication</b> and enter the callback address above under <b>Valid redirect URIs</b>." tags={bold} /></li>
          <li><T text="Copy the secret from the tab <b>Credentials</b>. The address of the provider is <span>https://YOUR-SERVER/realms/REALM</span>." tags={bold} /></li>
          <li><T text="For roles from Keycloak roles: under <b>Client scopes</b>, <b>roles</b>, <b>Mappers</b>, <b>realm roles</b> turn on <b>Add to ID token</b>. Then enter <span>realm_access.roles</span> as the name of the group list, under More settings below." tags={bold} /></li>
        </ol>
      );
    case 'google':
      return (
        <ol className="how-steps">
          <li><T text="In the Google Cloud console open <b>Credentials</b> and create an <b>OAuth client ID</b> of the type <b>Web application</b>. Enter the callback address above under <b>Authorized redirect URIs</b>. Google accepts only names with a public ending such as .com or .org." tags={bold} /></li>
          <li><T text="Copy the client ID and the client secret. The address of the provider is <span>https://accounts.google.com</span>." tags={bold} /></li>
          <li>{t('Google names no groups, so roles cannot follow them. Create the accounts in ILIOS; each person then links theirs on the profile page.')}</li>
        </ol>
      );
    default:
      return (
        <ol className="how-steps">
          <li>{t('Create an application there, also called client or app registration: a web application with a client secret and the authorization code flow. Enter the callback address above as redirect URI.')}</li>
          <li>{t('Copy the client ID, the client secret and the address the provider calls itself (issuer).')}</li>
          <li>{t('For roles from groups, let the provider put the groups into the ID token. ILIOS reads nothing else.')}</li>
        </ol>
      );
  }
}

function RoleRules({ rules, onChange, error }: { rules: RoleRule[]; onChange: (r: RoleRule[]) => void; error?: string | null }) {
  const set = (i: number, r: Partial<RoleRule>) => onChange(rules.map((x, n) => (n === i ? { ...x, ...r } : x)));
  return (
    <Field label={t('Which group gets which role')} error={error} hint={t('With several groups the most powerful role counts. Nobody becomes an administrator without a line that says so.')}>
      <div className="stack-sm">
        {rules.map((r, i) => (
          <div className="row role-rule" key={i}>
            <span>{t('Members of')}</span>
            <Input aria-label={t('Group {n} at the provider', { n: i + 1 })} value={r.group} onChange={(e) => set(i, { group: e.target.value })} />
            <span>{t('get the role')}</span>
            <Select aria-label={t('Role of group {n}', { n: i + 1 })} value={r.role} onChange={(e) => set(i, { role: e.target.value as Role })} options={ROLES.map((x) => ({ value: x, label: roleName(x) }))} />
            <IconButton label={t('Remove group {n}', { n: i + 1 })} onClick={() => onChange(rules.filter((_, n) => n !== i))}>
              <Trash2 size={14} />
            </IconButton>
          </div>
        ))}
        <div>
          <Button size="sm" icon={<Plus size={13} aria-hidden />} onClick={() => onChange([...rules, { group: '', role: 'viewer' }])}>
            {t('Add a group')}
          </Button>
        </div>
      </div>
    </Field>
  );
}

/** What happens to the role when somebody leaves their groups, in the words of the chosen rule. */
export function groupLossText(auto: AutoCreate): string {
  return auto === 'mapped'
    ? t('ILIOS looks at the groups only when somebody signs in. Whoever has left all of these groups is refused the next time. A session that is open goes on, so disable the user in ILIOS as well when it is urgent.')
    : t('ILIOS looks at the groups only when somebody signs in. Whoever has left all of these groups becomes a viewer the next time. A session that is open goes on with the old role.');
}

function ProviderForm({ stored }: { stored: LoginProvider }) {
  const { can } = useAuth();
  const toast = useToast();
  const [d, setD] = useState<Draft>(() => toDraft(stored));
  const [dirty, setDirty] = useState(false);
  const [kind, setKind] = useState<Kind>(() => (stored.issuer ? kindOf(stored.issuer) : 'entra'));
  const allowNext = useUnsavedGuard(dirty, t('You have unsaved changes to the login provider. Leave this page and discard them?'));
  const change = (x: Partial<Draft>) => {
    setDirty(true);
    setD((old) => ({ ...old, ...x }));
  };

  const test = useApiMutation(() => api.post<{ ok: boolean; keys?: number; problem?: string }>('/auth/oidc/provider/test', { issuer: d.issuer.trim(), ca_pem: d.ca_pem.trim() || undefined }));
  const save = useApiMutation(() => api.put<LoginProvider>('/auth/oidc/provider', toBody(d)), {
    invalidate: ['/auth/oidc/provider', '/auth/methods'],
    onSuccess: (p) => {
      setD(toDraft(p));
      setDirty(false);
      toast.success(t('Login provider saved'), p.enabled ? t('Now link your own account on your profile page and try it out.') : undefined);
    },
  });
  const remove = useApiMutation(() => api.del('/auth/oidc/provider'), {
    invalidate: ['/auth/oidc/provider', '/auth/methods'],
    onSuccess: () => {
      allowNext();
      toast.success(t('Login provider removed'));
    },
    onError: (e) => toast.error(t('Could not remove the login provider'), errorMessage(e)),
  });

  const fields = save.error instanceof ApiError ? save.error.fieldErrors() : {};
  const wrong = (f: string) => (fields[f] ? tServer(fields[f]) : null);
  const shownInForm = ['name', 'issuer', 'client_id', 'client_secret', 'role_mapping', 'scopes', 'groups_claim', 'ca_pem', 'trusted_mfa'].some((f) => fields[f]);
  // an empty text removes the stored secret
  const removeSecret = stored.has_client_secret === true && d.client_secret === '';
  const secretNeeded = d.client_secret === null && !!stored.issuer && d.issuer.trim() !== stored.issuer;
  const problem = stored.redirect_uri_problem ? tServer(stored.redirect_uri_problem) : null;

  return (
    <div className="stack">
      <Summary tone={stored.enabled ? 'ok' : 'neutral'}>
        {stored.enabled
          ? `${t('People can sign in through {name}.', { name: stored.name ?? '' })} ${tn(stored.linked_users, '{n} account is linked with it.', '{n} accounts are linked with it.')}`
          : stored.configured
            ? t('The login provider {name} is prepared, but switched off.', { name: stored.name ?? '' })
            : t('Everybody signs in with an ILIOS password or a passkey. If your company has a login provider, people can use the account they already have.')}
      </Summary>

      <Panel title={t('1. Create an application at the provider')}>
        <div className="form-stack">
          <Field label={t('Your provider')} htmlFor="lp-kind">
            <Select
              id="lp-kind"
              value={kind}
              onChange={(e) => {
                const k = e.target.value as Kind;
                setKind(k);
                if (k === 'google' && !d.issuer) change({ issuer: GOOGLE });
              }}
              options={[
                { value: 'entra', label: 'Microsoft Entra ID' },
                { value: 'keycloak', label: 'Keycloak' },
                { value: 'google', label: 'Google' },
                { value: 'other', label: t('Another one with OpenID Connect') },
              ]}
            />
          </Field>
          {stored.redirect_uri ? (
            <Field label={t('Callback address')} hint={t('The provider sends people back to this address. Enter it there exactly as it is.')}>
              <div className="input-group">
                <div className="secret-box grow">{stored.redirect_uri}</div>
                <CopyButton value={stored.redirect_uri} label={t('Copy the callback address')} />
              </div>
            </Field>
          ) : (
            <div className="banner banner-warn" role="note">
              <div>
                <strong>{t('First set the web address of this console.')}</strong> {t('Without it there is no callback address to enter at the provider.')} {problem ? `(${problem})` : null}{' '}
                {can('settings:write') ? <Link to={WEB_ADDRESS_SETTING}>{t('Open settings')}</Link> : null}
              </div>
            </div>
          )}
          <Steps kind={kind} />
        </div>
      </Panel>

      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Panel title={t('2. Enter its details here')}>
          <div className="form-stack">
            <Field label={t('Name on the sign-in page')} htmlFor="lp-name" required error={wrong('name')} hint={t('The button reads “Sign in with …”.')}>
              <Input id="lp-name" value={d.name} maxLength={64} onChange={(e) => change({ name: e.target.value })} placeholder={t('e.g. your company account')} />
            </Field>
            <Field label={t('Address of the provider (issuer)')} htmlFor="lp-issuer" required error={wrong('issuer')}>
              <div className="input-group">
                <Input
                  id="lp-issuer"
                  mono
                  className="grow"
                  value={d.issuer}
                  onChange={(e) => {
                    test.reset();
                    change({ issuer: e.target.value });
                  }}
                  placeholder={kind === 'entra' ? 'https://login.microsoftonline.com/…/v2.0' : kind === 'google' ? GOOGLE : 'https://id.example.org/realms/staff'}
                />
                <Button loading={test.isPending} disabled={!d.issuer.trim()} onClick={() => test.mutate()}>
                  {t('Test')}
                </Button>
              </div>
            </Field>
            {test.error ? <InlineError error={test.error} /> : null}
            {test.data ? (
              test.data.ok ? (
                <p role="status" style={{ margin: 0 }}>{t('The provider answers and the address is right. Whether the client ID and the secret are right shows at the first sign-in.')}</p>
              ) : (
                <div className="inline-error" role="alert">
                  {t('This does not work yet:')} {tServer(test.data.problem ?? '')}
                </div>
              )
            ) : null}
            <Field label={t('Client ID')} htmlFor="lp-client" required error={wrong('client_id')}>
              <Input id="lp-client" mono autoComplete="off" value={d.client_id} onChange={(e) => change({ client_id: e.target.value })} />
            </Field>
            <Field
              label={t('Client secret')}
              htmlFor="lp-secret"
              error={wrong('client_secret') ?? (secretNeeded ? t('The address of the provider changed, so enter the secret again. The stored one is never sent to another address.') : null)}
              hint={t('Stored encrypted and never shown again.')}
            >
              <Input
                id="lp-secret"
                type="password"
                autoComplete="off"
                value={d.client_secret ?? ''}
                placeholder={stored.has_client_secret ? t('Stored — leave empty to keep') : undefined}
                disabled={removeSecret}
                onChange={(e) => change({ client_secret: e.target.value || (stored.has_client_secret ? null : '') })}
              />
              {stored.has_client_secret ? (
                <Checkbox checked={removeSecret} onChange={(v) => change({ client_secret: v ? '' : null })} label={t('Remove the stored secret (only for a provider that asks for none)')} />
              ) : null}
            </Field>
          </div>
        </Panel>

        <Panel title={t('3. Who may come in, and with which role')}>
          <div className="form-stack">
            <Field label={t('At the first sign-in through the provider')} htmlFor="lp-auto">
              <Select
                id="lp-auto"
                value={d.auto_create}
                onChange={(e) => change({ auto_create: e.target.value as AutoCreate })}
                options={[
                  { value: 'off', label: t('Nobody gets an account by themselves') },
                  { value: 'mapped', label: t('Members of the groups below get an account') },
                  { value: 'all', label: t('Everybody whom the provider lets in gets an account') },
                ]}
              />
            </Field>
            {d.auto_create === 'off' ? (
              <p className="muted" style={{ margin: 0 }}>{t('Create the users under Users. Each of them links the account on the profile page, and only then the button works for them.')}</p>
            ) : d.auto_create === 'all' ? (
              <div className="banner banner-warn" role="note">
                {kind === 'google'
                  ? t('Everybody in the world can have a Google account. With this choice each of them could look into your ILIOS as a viewer. Choose another one unless the application is limited to your organisation.')
                  : t('Everybody with an account at the provider can then look into ILIOS as a viewer. Choose this only for a provider of your own.')}
              </div>
            ) : null}
            <RoleRules rules={d.role_mapping} onChange={(role_mapping) => change({ role_mapping })} error={wrong('role_mapping')} />
            {d.role_mapping.length > 0 || d.auto_create === 'mapped' ? <p className="muted" style={{ margin: 0 }}>{groupLossText(d.auto_create)}</p> : null}
            <p className="muted small" style={{ margin: 0 }}>
              {t('This concerns accounts that were created by a sign-in. An account you created yourself keeps its role, and so does everybody whose role you change by hand. The last administrator always stays one.')}
            </p>
            {d.role_mapping.some((r) => r.role === 'admin') ? (
              <div className="banner banner-warn" role="note">
                {t('Whoever manages this group at the provider decides who controls ILIOS. Each new administrator opens an incident, so that the others notice.')}
              </div>
            ) : null}
          </div>
        </Panel>

        <Panel title={t('4. Switch it on')}>
          <div className="form-stack">
            <Switch
              checked={d.enabled}
              onChange={(enabled) => change({ enabled })}
              disabled={!d.enabled && !stored.redirect_uri}
              label={t('Show the button on the sign-in page')}
              hint={stored.redirect_uri ? t('ILIOS asks the provider when you save, so that a typing error shows now and not at the first sign-in.') : t('First set the web address of this console, see above.')}
            />
            <details className="settings-tech">
              <summary>{t('More settings')}</summary>
              <div className="form-stack" style={{ marginTop: 10 }}>
                <Switch
                  checked={d.password_for_linked}
                  onChange={(password_for_linked) => change({ password_for_linked })}
                  label={t('Linked users may also use their ILIOS password')}
                  hint={t('Off: when the provider does not answer, they have to wait. Administrators can always use their password.')}
                />
                <Field label={t('Name of the group list (claim)')} htmlFor="lp-claim" error={wrong('groups_claim')} hint={t('Where the ID token names the groups, normally groups. For Keycloak roles: realm_access.roles.')}>
                  <Input id="lp-claim" mono value={d.groups_claim} onChange={(e) => change({ groups_claim: e.target.value })} />
                </Field>
                <Field label={t('Requested data (scopes)')} htmlFor="lp-scopes" error={wrong('scopes')} hint={t('Some providers send groups only when groups is added here.')}>
                  <Input id="lp-scopes" mono value={d.scopes} onChange={(e) => change({ scopes: e.target.value })} />
                </Field>
                <Field label={t('Words for a second factor at the provider')} htmlFor="lp-mfa" error={wrong('trusted_mfa')} hint={t('Values of amr or acr, for example mfa. When the provider sends one of them, ILIOS does not ask for its own second factor. Empty: ILIOS always asks whoever has one.')}>
                  <Input id="lp-mfa" mono value={d.trusted_mfa} onChange={(e) => change({ trusted_mfa: e.target.value })} />
                </Field>
                <Field label={t('CA certificate of the provider (PEM)')} htmlFor="lp-ca" error={wrong('ca_pem')} hint={t('Only when the provider uses a certificate of your own authority.')}>
                  <Textarea id="lp-ca" mono rows={4} value={d.ca_pem} onChange={(e) => change({ ca_pem: e.target.value })} />
                </Field>
              </div>
            </details>
            {wrong('enabled') ? <div className="inline-error" role="alert">{wrong('enabled')}</div> : null}
            {save.error && !shownInForm && !fields.enabled ? <InlineError error={save.error} /> : null}
            {shownInForm ? <div className="inline-error" role="alert">{t('Not saved. The field that has to be corrected is marked above.')}</div> : null}
            <div className="settings-actions">
              {stored.configured ? (
                <ConfirmButton
                  variant="ghost"
                  icon={<Trash2 size={13} />}
                  title={t('Remove the login provider')}
                  message={t('Nobody can sign in through {name} any more. Users without an ILIOS password then need one from you. The links stay stored: they work again when you enter the same provider again.', { name: stored.name ?? '' })}
                  confirmLabel={t('Remove')}
                  onConfirm={() => remove.mutateAsync(undefined)}
                >
                  {t('Remove')}
                </ConfirmButton>
              ) : null}
              <Button type="submit" variant="primary" loading={save.isPending} disabled={!dirty || !d.name.trim() || !d.issuer.trim() || !d.client_id.trim() || secretNeeded}>
                {t('Save')}
              </Button>
            </div>
          </div>
        </Panel>
      </form>
    </div>
  );
}

export function LoginProviderTab() {
  const q = useApiQuery<LoginProvider>('/auth/oidc/provider', undefined, { refetchOnWindowFocus: false });
  // a new form when a provider appears or disappears, not when it is only saved
  return <QueryState query={q}>{(p) => <ProviderForm key={p.configured ? 'stored' : 'new'} stored={p} />}</QueryState>;
}
