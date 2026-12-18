import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { X } from 'lucide-react';

export type ToastTone = 'info' | 'success' | 'error' | 'warning' | 'incident';

export interface Toast {
  id: number;
  tone: ToastTone;
  title: string;
  body?: ReactNode;
  href?: string;
}

interface ToastApi {
  push(t: Omit<Toast, 'id'>, ttlMs?: number): void;
  success(title: string, body?: ReactNode): void;
  error(title: string, body?: ReactNode): void;
}

const Ctx = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((t) => t.id !== id)), []);

  const push = useCallback(
    (t: Omit<Toast, 'id'>, ttlMs = 6000) => {
      const id = ++seq.current;
      setToasts((ts) => [...ts.slice(-4), { ...t, id }]);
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
      <div className="toasts" role="region" aria-live="polite" aria-label="Notifications">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`} role={t.tone === 'error' ? 'alert' : 'status'}>
            <div className="toast-body">
              <div className="toast-title">
                {t.href ? (
                  <Link to={t.href} onClick={() => dismiss(t.id)}>
                    {t.title}
                  </Link>
                ) : (
                  t.title
                )}
              </div>
              {t.body ? <div className="toast-text">{t.body}</div> : null}
            </div>
            <button type="button" className="icon-btn" aria-label="Dismiss notification" onClick={() => dismiss(t.id)}>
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
