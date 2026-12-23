import { useEffect, useState } from 'react';
import { useAuth } from '../../auth/AuthContext';
import { outageTitle } from '../../components/QueryState';
import { Button } from '../../components/ui';
import { t } from '../../i18n';
import { AuthLayout } from './AuthLayout';

/**
 * Stands where the asked-for page will be while the server or its database is away. It does not send anybody to the
 * sign-in form: the session is most likely still good, and the page continues where it was as soon as there is an answer.
 */
export function OutagePage() {
  const { outage, retryNow } = useAuth();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  if (!outage) return null;
  const { error, trying, nextTry } = outage;
  const seconds = Math.max(1, Math.ceil((nextTry - now) / 1000));
  return (
    <AuthLayout title={outageTitle(error)}>
      <div className="form-stack">
        <p style={{ margin: 0 }} role="status">
          {t('This usually lasts only a moment. The page you asked for opens by itself as soon as the server is ready.')}
        </p>
        <p className="muted" style={{ margin: 0 }}>
          {trying ? t('Trying now…') : t('Next attempt in {seconds} s.', { seconds })}
        </p>
        <Button variant="primary" loading={trying} onClick={retryNow}>
          {t('Try now')}
        </Button>
        <p className="muted small" style={{ margin: 0 }}>
          {error.code === 'database_unavailable'
            ? t('If it does not pass, check on the server that the PostgreSQL service is running and that its disk is not full.')
            : t('If it does not pass, check that the ILIOS server is running and that this computer has a network connection.')}{' '}
          {error.status ? <span className="mono">({error.status} {error.code})</span> : null}
        </p>
      </div>
    </AuthLayout>
  );
}
