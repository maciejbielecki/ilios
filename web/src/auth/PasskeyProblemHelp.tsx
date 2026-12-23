import { Link } from 'react-router';
import { PasskeyError } from './passkeys';
import { t } from '../i18n';

/** The way out next to the message, when the certificate of the server may be the reason. */
export function PasskeyProblemHelp({ error }: { error: unknown }) {
  if (!(error instanceof PasskeyError) || (error.problem !== 'certificate' && error.problem !== 'cancelled')) return null;
  return (
    <>
      {' '}
      <Link to="/trust">{t('See how to make this computer trust the server.')}</Link>
    </>
  );
}
