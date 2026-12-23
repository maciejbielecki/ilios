import { useAuth } from '../../auth/AuthContext';
import { ReauthDialog } from '../../components/ReauthDialog';
import { Button } from '../../components/ui';
import { t } from '../../i18n';
import { MfaPanel } from '../profile/MfaPanel';
import { PasskeysPanel } from '../profile/PasskeysPanel';
import { AuthLayout } from './AuthLayout';

/**
 * Stands before the console while this administrator has to set up a second step (the server refuses everything else).
 * App.tsx keeps it until the recovery codes are saved, although the server is content a moment earlier.
 */
export default function MfaEnrollmentPage({ onDone }: { onDone: () => void }) {
  const auth = useAuth();
  return (
    <>
      <AuthLayout wide keepLanguage title={t('Protect your account first')} subtitle={t('Administrators of this server need a second step when they sign in. Set up one of these two; you can add the other later on your profile page.')}>
        <div className="stack">
          <PasskeysPanel onAdded={onDone} />
          <MfaPanel onAdded={onDone} />
          <Button variant="ghost" onClick={() => void auth.logout()}>
            {t('Sign out')}
          </Button>
        </div>
      </AuthLayout>
      <ReauthDialog />
    </>
  );
}
