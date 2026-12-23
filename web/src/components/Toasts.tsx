import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { X } from 'lucide-react';
import { t } from '../i18n';

export type ToastTone = 'info' | 'success' | 'error' | 'warning' | 'incident';

export interface Toast {
  id: number;
  tone: ToastTone;
  title: string;
  body?: ReactNode;
  href?: string;
}

interface ToastApi {
  push(toast: Omit<Toast, 'id'>, ttlMs?: number): void;
  success(title: string, body?: ReactNode): void;
  error(title: string, body?: ReactNode): void;
}

const Ctx = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((toast) => toast.id !== id)), []);

  const push = useCallback(
    (toast: Omit<Toast, 'id'>, ttlMs = 6000) => {
      const id = ++seq.current;
      setToasts((ts) => [...ts.slice(-4), { ...toast, id }]);
      if (ttlMs > 0) setTimeout(() => dismiss(id), ttlMs);
    },
    [dismiss],
  );

  const api = useMemo<ToastApi>(
    () => ({
      push,
      success: (title, body) => push({ tone: 'success', title, body }, 4000),
      error: (title, body) => push({ tone: 'error', title, body }, 9000),
    }),
    [push],
  );

  return (
    <Ctx.Provider value={api}>
      {children}
      <div className="toasts" role="region" aria-live="polite" aria-label={t('Notifications')}>
        {toasts.map((toast) => (
          <div key={toast.id} className={`toast toast-${toast.tone}`} role={toast.tone === 'error' ? 'alert' : 'status'}>
            <div className="toast-body">
              <div className="toast-title">
                {toast.href ? (
                  <Link to={toast.href} onClick={() => dismiss(toast.id)}>
                    {toast.title}
                  </Link>
                ) : (
                  toast.title
                )}
              </div>
              {toast.body ? <div className="toast-text">{toast.body}</div> : null}
            </div>
            <button type="button" className="icon-btn" aria-label={t('Dismiss notification')} onClick={() => dismiss(toast.id)}>
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast(): ToastApi {
  const c = useContext(Ctx);
  if (!c) throw new Error('useToast outside ToastProvider');
  return c;
}
