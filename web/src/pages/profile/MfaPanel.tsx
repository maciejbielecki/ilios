import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { MfaSetupResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge } from '../../components/badges';
import { QrCode } from '../../components/QrCode';
import { useToast } from '../../components/Toasts';
import { Button, CopyButton, Field, InlineError, Input, Panel } from '../../components/ui';
import { t, tc } from '../../i18n';
import { RecoveryCodes } from './RecoveryCodes';

/** The authenticator app. `onAdded` is called when it is on and the recovery codes are saved. */
export function MfaPanel({ onAdded }: { onAdded?: () => void }) {
  const auth = useAuth();
  const toast = useToast();
  const enabled = auth.me?.mfa_enabled ?? auth.user?.mfa_enabled ?? false;
  // with passkeys two-step sign-in is on without an app
  const factors = auth.me?.second_factors;
  const byApp = factors ? factors.includes('totp') : enabled;
  const hasPassword = auth.me?.has_password !== false;
  const [setup, setSetup] = useState<MfaSetupResponse | null>(null);
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [disable, setDisable] = useState({ password: '', code: '' });

  const start = useApiMutation(() => api.post<MfaSetupResponse>('/auth/mfa/setup'), {
    onSuccess: (r) => {
      setSetup(r);
      setCode('');
    },
    onError: (e) => toast.error(t('Could not start MFA enrolment'), errorMessage(e)),
  });
  const enable = useApiMutation(() => api.post<{ recovery_codes: string[] }>('/auth/mfa/enable', { code: code.trim() }), {
    onSuccess: async (r) => {
      setSetup(null);
      const codes = r?.recovery_codes ?? [];
      if (codes.length) setRecovery(codes);
      else toast.success(t('The authenticator app is added'), t('Your recovery codes stay valid. There are no new ones.'));
      await auth.refresh();
      if (!codes.length) onAdded?.();
    },
  });
  const off = useApiMutation(() => api.post<{ mfa_enabled?: boolean }>('/auth/mfa/disable', hasPassword ? disable : { code: disable.code }), {
    onSuccess: async (r) => {
      if (r?.mfa_enabled) toast.success(t('The authenticator app is removed'), t('Your passkeys stay, and with them two-step sign-in.'));
      else toast.success(t('Two-factor authentication disabled'));
      setDisable({ password: '', code: '' });
      await auth.refresh();
    },
  });

  return (
    <Panel title={t('Two-factor authentication')} actions={<BoolBadge value={enabled} yes={tc('task', 'Enabled')} no={t('Not enabled')} />}>
      {recovery ? (
        <RecoveryCodes
          codes={recovery}
          onSaved={() => {
            setRecovery(null);
            onAdded?.();
          }}
        />
      ) : byApp ? (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            off.mutate();
          }}
        >
          <p className="muted" style={{ margin: 0 }}>
            {!hasPassword
              ? t('Sign-in asks for a code from your authenticator app. To remove the app, enter a current code.')
              : factors?.includes('passkey')
                ? t('Sign-in asks for a code from your authenticator app or for a passkey. To remove the app, confirm with your password and a current code.')
                : t('Sign-in requires a code from your authenticator app. To disable it, confirm with your password and a current code.')}
          </p>
          <div className="form-grid">
            {hasPassword ? (
              <Field label={t('Password')} htmlFor="mfa-off-pw" required>
                <Input id="mfa-off-pw" type="password" autoComplete="current-password" value={disable.password} onChange={(e) => setDisable({ ...disable, password: e.target.value })} />
              </Field>
            ) : null}
            <Field label={t('Authenticator code')} htmlFor="mfa-off-code" required>
              <Input id="mfa-off-code" mono autoComplete="one-time-code" value={disable.code} onChange={(e) => setDisable({ ...disable, code: e.target.value })} />
            </Field>
          </div>
          {off.error ? <InlineError error={off.error} /> : null}
          <div className="form-actions">
            <Button type="submit" variant="danger" loading={off.isPending} disabled={(hasPassword && !disable.password) || !disable.code}>
              {factors?.includes('passkey') ? t('Remove the app') : t('Disable MFA')}
            </Button>
          </div>
        </form>
      ) : setup ? (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            enable.mutate();
          }}
        >
          <p className="muted" style={{ margin: 0 }}>
            {t('Open an authenticator app on your phone, for example Microsoft Authenticator, Google Authenticator or Aegis. Add an account and scan this picture. Then enter the 6-digit code the app shows.')}
          </p>
          <QrCode text={setup.otpauth_url} label={t('QR code for your authenticator app')} />
          <p className="muted small" style={{ margin: 0 }}>
            {t('If you cannot scan it, choose “enter a setup key” in the app and type the secret below. Do not show the picture or the secret to anybody.')}
          </p>
          <Field label={t('Secret')}>
            <div className="input-group">
              <div className="secret-box grow">{setup.secret}</div>
              <CopyButton value={setup.secret} label={t('Copy secret')} />
            </div>
          </Field>
          <Field label={t('otpauth URI')}>
            <div className="input-group">
              <div className="secret-box grow small">{setup.otpauth_url}</div>
              <CopyButton value={setup.otpauth_url} label={t('Copy otpauth URI')} />
            </div>
          </Field>
          <Field label={t('Code from your app')} htmlFor="mfa-code" required>
            <Input id="mfa-code" mono autoComplete="one-time-code" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          {enable.error ? <InlineError error={enable.error} /> : null}
          <div className="form-actions">
            <Button variant="ghost" onClick={() => setSetup(null)}>
              {t('Cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={enable.isPending} disabled={!code.trim()}>
              {t('Enable MFA')}
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack-sm">
          <p className="muted" style={{ margin: 0 }}>
            {enabled
              ? t('Your passkey is the second step after your password. You can add an authenticator app as a second means, for devices without a passkey.')
              : t('Protect your account with a time-based one-time code (TOTP) in addition to your password.')}
          </p>
          <div>
            <Button variant={enabled ? 'secondary' : 'primary'} icon={<ShieldCheck size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
              {enabled ? t('Add an authenticator app') : t('Set up two-factor authentication')}
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}
