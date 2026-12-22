import type { ReactNode } from 'react';
import { Logo } from '../../components/Logo';
import { SourceLink } from '../../components/SourceLink';
import { cx, Spinner } from '../../components/ui';

export function AuthLayout({ title, subtitle, children, wide }: { title: string; subtitle?: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <div className="auth-screen">
      <main className={cx('auth-card', wide && 'auth-card-wide')}>
        <div className="auth-brand">
          <Logo size={56} />
          <div>
            <div className="auth-word">ILIOS</div>
            <div className="auth-tag">Infrastructure security monitoring</div>
          </div>
        </div>
        <h1 className="auth-title">{title}</h1>
        {subtitle ? <p className="auth-sub">{subtitle}</p> : null}
        {children}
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
        <Spinner label="Loading session" />
      </div>
    </div>
  );
}
