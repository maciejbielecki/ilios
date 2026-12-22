import type { ReactNode } from 'react';
import { Logo } from '../../components/Logo';
import { SourceLink } from '../../components/SourceLink';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { cx, Spinner } from '../../components/ui';
import { t } from '../../i18n';

export function AuthLayout({ title, subtitle, children, wide, keepLanguage }: { title: string; subtitle?: ReactNode; children: ReactNode; wide?: boolean; /** No language switch: it loads the page again, which would lose this step. */ keepLanguage?: boolean }) {
  return (
    <div className="auth-screen">
      <main className={cx('auth-card', wide && 'auth-card-wide')}>
        <div className="auth-brand">
          <Logo size={56} />
          <div>
            <div className="auth-word">ILIOS</div>
            <div className="auth-tag">{t('Infrastructure security monitoring')}</div>
          </div>
        </div>
        <h1 className="auth-title">{title}</h1>
        {subtitle ? <p className="auth-sub">{subtitle}</p> : null}
        {children}
        {keepLanguage ? null : <LanguageSwitch />}
        <SourceLink variant="auth" />
      </main>
    </div>
  );
}

export function FullScreenLoader() {
  return (
    <div className="auth-screen">
      <div className="auth-loading">
        <Logo size={48} />
        <Spinner label={t('Loading session')} />
      </div>
    </div>
  );
}
