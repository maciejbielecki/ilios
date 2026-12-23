// Small, dependency-light UI primitives. Styling lives in styles/app.css.

import {
  forwardRef,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as RTabs from '@radix-ui/react-tabs';
import { Check, ChevronRight, Copy, Loader2, X } from 'lucide-react';
import { Link, NavLink } from 'react-router';
import { t } from '../i18n';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: 'sm' | 'md';
  loading?: boolean;
  icon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'md', loading, icon, className, children, disabled, type = 'button', ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={cx('btn', `btn-${variant}`, size === 'sm' && 'btn-sm', className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Loader2 className="spin" size={14} aria-hidden /> : icon}
      {children ? <span>{children}</span> : null}
    </button>
  );
});

export function IconButton({
  label,
  children,
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return (
    <button type="button" className={cx('icon-btn', className)} aria-label={label} title={label} {...rest}>
      {children}
    </button>
  );
}

export function CopyButton({ value, label = t('Copy') }: { value: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  function flash(next: 'done' | 'failed') {
    setState(next);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState('idle'), next === 'done' ? 1500 : 3000);
  }
  function copy() {
    // `clipboard` is missing in insecure contexts and `writeText` rejects when permission is denied.
    const write = navigator.clipboard?.writeText(value);
    if (!write) {
      flash('failed');
      return;
    }
    write.then(
      () => flash('done'),
      () => flash('failed'),
    );
  }
  return (
    <IconButton
      label={state === 'done' ? t('Copied') : state === 'failed' ? t('Copy failed: select and copy manually') : label}
      onClick={copy}
    >
      {state === 'done' ? <Check size={14} /> : state === 'failed' ? <X size={14} /> : <Copy size={14} />}
    </IconButton>
  );
}

// ---------------------------------------------------------------------------
// Layout blocks
// ---------------------------------------------------------------------------

export function PageHeader({
  title,
  subtitle,
  actions,
  icon,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div className="page-title">
        {icon ? <span className="page-icon" aria-hidden>{icon}</span> : null}
        <div>
          <h1>{title}</h1>
          {subtitle ? <p className="page-subtitle">{subtitle}</p> : null}
        </div>
      </div>
      {actions ? <div className="page-actions">{actions}</div> : null}
    </header>
  );
}

/**
 * Page width wrapper. `width="full"` (default): dashboards, tables, split views: the whole content area, no cap.
 * `width="reading"`: forms, settings, documents: a column of at most 1080 px, centred in the content area (so a
 * form is never glued to the left edge of a wide screen); an optional `aside` sits to its right from 1440 px
 * (380 px wide, sticky under the top bar) and below the column on narrower screens.
 * Pages that do not use `Page` keep working: `.content` simply has no cap any more.
 *
 *   <Page width="reading" aside={<Panel title="What this does">…</Panel>} asideLabel="About this setting">
 *     <PageHeader title="Notification channels" />
 *     <Panel>…form…</Panel>
 *   </Page>
 */
export function Page({
  width = 'full',
  aside,
  asideLabel = t('Related information'),
  className,
  children,
}: {
  width?: 'full' | 'reading';
  aside?: ReactNode;
  asideLabel?: string;
  className?: string;
  children: ReactNode;
}) {
  if (width === 'full') {
    return (
      <div className={cx('page', 'page-full', className)}>
        {children}
        {aside ? (
          <aside className="page-aside-below" aria-label={asideLabel}>
            {aside}
          </aside>
        ) : null}
      </div>
    );
  }
  return (
    <div className={cx('page', 'page-reading', aside ? 'has-aside' : null, className)}>
      <div className="page-main">{children}</div>
      {aside ? (
        <aside className="page-aside" aria-label={asideLabel}>
          {aside}
        </aside>
      ) : null}
    </div>
  );
}

export function Panel({
  title,
  actions,
  children,
  className,
  flush,
  id,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
  id?: string;
}) {
  return (
    <section className={cx('panel', className)} aria-labelledby={title && id ? `${id}-title` : undefined}>
      {title || actions ? (
        <div className="panel-head">
          {title ? (
            <h2 className="panel-title" id={id ? `${id}-title` : undefined}>
              {title}
            </h2>
          ) : (
            <span />
          )}
          {actions ? <div className="panel-actions">{actions}</div> : null}
        </div>
      ) : null}
      <div className={cx('panel-body', flush && 'flush')}>{children}</div>
    </section>
  );
}

export function Toolbar({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx('toolbar', className)}>{children}</div>;
}

export function KeyValue({ items, cols = 1 }: { items: [ReactNode, ReactNode][]; cols?: 1 | 2 | 3 }) {
  return (
    <dl className={cx('kv', `kv-cols-${cols}`)}>
      {items.map(([k, v], i) => (
        <div className="kv-row" key={i}>
          <dt>{k}</dt>
          <dd>{v === null || v === undefined || v === '' ? <span className="muted">—</span> : v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span className={cx('mono', className)} title={title}>
      {children}
    </span>
  );
}

export function Spinner({ label = t('Loading') }: { label?: string }) {
  return (
    <span className="spinner" role="status">
      <Loader2 className="spin" size={16} aria-hidden />
      <span className="sr-only">{label}</span>
    </span>
  );
}

export function Skeleton({ rows = 4, height = 14 }: { rows?: number; height?: number }) {
  return (
    <div className="skeleton-block" aria-hidden>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ height, width: `${92 - ((i * 17) % 35)}%` }} />
      ))}
    </div>
  );
}

export function EmptyState({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="state-panel state-empty">
      {icon}
      <h3>{title}</h3>
      {children ? <div className="state-text">{children}</div> : null}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  tone,
  to,
}: {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  tone?: 'default' | 'good' | 'bad' | 'warn' | 'accent';
  to?: string;
}) {
  const body = (
    <>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint ? <div className="stat-hint">{hint}</div> : null}
    </>
  );
  const cls = cx('stat', tone && `stat-${tone}`);
  if (to) {
    return (
      <Link to={to} className={cls}>
        {body}
      </Link>
    );
  }
  return <div className={cls}>{body}</div>;
}

export function Disclosure({
  title,
  count,
  defaultOpen = false,
  actions,
  children,
  id,
  flush,
  problem = false,
}: {
  title: ReactNode;
  count?: number;
  defaultOpen?: boolean;
  actions?: ReactNode;
  children: ReactNode;
  id?: string;
  flush?: boolean;
  /** Something inside needs attention: the section opens and cannot be closed over it. It stays open afterwards. */
  problem?: boolean;
}) {
  const auto = useId();
  const base = id ?? auto;
  const [open, setOpen] = useState(defaultOpen);
  if (problem && !open) setOpen(true);
  return (
    <section className={cx('panel', 'disclosure', open && 'open')}>
      <div className="disclosure-head">
        <button
          type="button"
          className="disclosure-toggle"
          aria-expanded={open}
          aria-controls={open ? `${base}-body` : undefined}
          id={`${base}-title`}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronRight size={14} className="disclosure-chevron" aria-hidden />
          <span className="disclosure-title">{title}</span>
          {count !== undefined ? <span className="disclosure-count">{count}</span> : null}
        </button>
        {actions ? <div className="panel-actions">{actions}</div> : null}
      </div>
      {open ? (
        <div className={cx('panel-body', flush && 'flush')} id={`${base}-body`} role="region" aria-labelledby={`${base}-title`}>
          {children}
        </div>
      ) : null}
    </section>
  );
}

export function Term({ children, help }: { children: ReactNode; help: string }) {
  const label = typeof children === 'string' ? `${children}: ${help}` : help;
  return (
    <abbr className="term" title={help} aria-label={label}>
      {children}
    </abbr>
  );
}

export function LinkTabs({
  tabs,
  ariaLabel = t('Sections'),
}: {
  tabs: { to: string; label: ReactNode; end?: boolean; hidden?: boolean }[];
  ariaLabel?: string;
}) {
  return (
    <nav className="tab-list" aria-label={ariaLabel}>
      {tabs
        .filter((entry) => !entry.hidden)
        .map((entry) => (
          <NavLink key={entry.to} to={entry.to} end={entry.end} className={({ isActive }) => cx('tab', isActive && 'active')}>
            {entry.label}
          </NavLink>
        ))}
    </nav>
  );
}

// ---------------------------------------------------------------------------
// Form controls
// ---------------------------------------------------------------------------

export function Field({
  label,
  hint,
  error,
  children,
  required,
  htmlFor,
  className,
}: {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | null;
  children: ReactNode;
  required?: boolean;
  htmlFor?: string;
  className?: string;
}) {
  return (
    <div className={cx('field', error && 'field-invalid', className)}>
      <label className="field-label" htmlFor={htmlFor}>
        {label}
        {required ? <span className="req" aria-hidden> *</span> : null}
      </label>
      {children}
      {error ? (
        <div className="field-error" role="alert">
          {error}
        </div>
      ) : hint ? (
        <div className="field-hint">{hint}</div>
      ) : null}
    </div>
  );
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { mono?: boolean }>(
  function Input({ className, mono, ...rest }, ref) {
    return <input ref={ref} className={cx('input', mono && 'mono', className)} {...rest} />;
  },
);

export function Textarea({ className, mono, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  return <textarea className={cx('input', 'textarea', mono && 'mono', className)} {...rest} />;
}

export function Select({
  className,
  options,
  placeholder,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & {
  options: readonly (string | { value: string; label: string; disabled?: boolean })[];
  placeholder?: string;
}) {
  return (
    <select className={cx('input', 'select', className)} {...rest}>
      {placeholder !== undefined ? <option value="">{placeholder}</option> : null}
      {options.map((o) =>
        typeof o === 'string' ? (
          <option key={o} value={o}>
            {o}
          </option>
        ) : (
          <option key={o.value} value={o.value} disabled={o.disabled}>
            {o.label}
          </option>
        ),
      )}
    </select>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
  id,
  hint,
  'aria-label': ariaLabel,
  'aria-labelledby': ariaLabelledby,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: ReactNode;
  disabled?: boolean;
  id?: string;
  hint?: ReactNode;
  /** Accessible name of the switch when it should differ from `label` (e.g. a row's name in a table). */
  'aria-label'?: string;
  'aria-labelledby'?: string;
}) {
  const auto = useId();
  const sid = id ?? auto;
  return (
    <div className="switch-row">
      <button
        id={sid}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabel ? undefined : (ariaLabelledby ?? `${sid}-label`)}
        aria-describedby={hint ? `${sid}-hint` : undefined}
        className={cx('switch', checked && 'on')}
        disabled={disabled}
        onClick={() => onChange(!checked)}
      >
        <span className="switch-thumb" />
      </button>
      <label htmlFor={sid} className="switch-label">
        <span id={`${sid}-label`}>{label}</span>
        {hint ? (
          <span id={`${sid}-hint`} className="field-hint">
            {hint}
          </span>
        ) : null}
      </label>
    </div>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label className={cx('checkbox', disabled && 'disabled')}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

/** Multi-select rendered as a list of checkboxes (keyboard friendly, no popover). */
export function CheckboxGroup({
  options,
  value,
  onChange,
  columns = 2,
}: {
  options: readonly { value: string; label: ReactNode }[];
  value: readonly string[];
  onChange: (v: string[]) => void;
  columns?: number;
}) {
  return (
    <div className="checkbox-group" style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}>
      {options.map((o) => (
        <Checkbox
          key={o.value}
          label={o.label}
          checked={value.includes(o.value)}
          onChange={(c) => onChange(c ? [...value, o.value] : value.filter((v) => v !== o.value))}
        />
      ))}
    </div>
  );
}

/** Text input that reports its value after the user stopped typing. */
export function SearchInput({
  value,
  onChange,
  placeholder = t('Search…'),
  delay = 300,
  ariaLabel,
  className,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  delay?: number;
  ariaLabel?: string;
  className?: string;
}) {
  const [v, setV] = useState(value);
  useEffect(() => setV(value), [value]);
  useEffect(() => {
    if (v === value) return;
    const ms = setTimeout(() => onChange(v), delay);
    return () => clearTimeout(ms);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v]);
  return (
    <input
      type="search"
      className={cx('input', 'search', className)}
      value={v}
      placeholder={placeholder}
      aria-label={ariaLabel ?? placeholder}
      onChange={(e) => setV(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === 'Enter') onChange(v);
        if (e.key === 'Escape') {
          setV('');
          onChange('');
        }
      }}
    />
  );
}

// ---------------------------------------------------------------------------
// Overlays
// ---------------------------------------------------------------------------

/**
 * Remembers the element that had focus when the dialog opened and puts focus back there on close. The dialogs
 * here are controlled `Dialog.Root`s without a `Dialog.Trigger`, so Radix has no trigger to return to (and its
 * own handler would focus a null one). The opener is captured in a layout effect: it runs when `open` turns
 * true, or on mount for a dialog that is only rendered while open, and before Radix's focus scope (a passive
 * effect) moves focus into the content.
 */
function useRestoreFocus(open: boolean) {
  const opener = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    if (!open) return;
    const a = document.activeElement;
    opener.current = a instanceof HTMLElement && a !== document.body ? a : null;
  }, [open]);
  return (e: Event) => {
    e.preventDefault();
    const el = opener.current;
    opener.current = null;
    if (el && el.isConnected) {
      el.focus(); // a no-op on a disabled or hidden element: checked below
      if (document.activeElement === el) return;
    }
    // The opener is gone (or cannot take focus): land on the page's main region rather than on <body>.
    const main = document.querySelector<HTMLElement>('main, [role="main"]');
    if (main) {
      if (!main.hasAttribute('tabindex')) main.setAttribute('tabindex', '-1');
      main.focus({ preventScroll: true });
    }
  };
}

export function Modal({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  wide,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const onCloseAutoFocus = useRestoreFocus(open);
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        {/* With a description Radix wires aria-describedby to it; without one it must not point at anything
            (a hidden copy of the title would make screen readers announce the title twice). */}
        <Dialog.Content className={cx('modal', wide && 'modal-wide')} onCloseAutoFocus={onCloseAutoFocus} {...(description ? {} : { 'aria-describedby': undefined })}>
          <div className="modal-head">
            <Dialog.Title className="modal-title">{title}</Dialog.Title>
            <Dialog.Close asChild>
              <IconButton label={t('Close')}>
                <X size={16} />
              </IconButton>
            </Dialog.Close>
          </div>
          {description ? <Dialog.Description className="modal-desc">{description}</Dialog.Description> : null}
          <div className="modal-body">{children}</div>
          {footer ? <div className="modal-foot">{footer}</div> : null}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Drawer({
  open,
  onOpenChange,
  title,
  children,
  actions,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
}) {
  const onCloseAutoFocus = useRestoreFocus(open);
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay overlay-light" />
        <Dialog.Content className="drawer" onCloseAutoFocus={onCloseAutoFocus}>
          <div className="drawer-head">
            <Dialog.Title className="modal-title">{title}</Dialog.Title>
            <div className="drawer-actions">
              {actions}
              <Dialog.Close asChild>
                <IconButton label={t('Close')}>
                  <X size={16} />
                </IconButton>
              </Dialog.Close>
            </div>
          </div>
          <Dialog.Description className="sr-only">{t('Details')}</Dialog.Description>
          <div className="drawer-body">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** A button that asks for confirmation in a modal before running `onConfirm`. */
export function ConfirmButton({
  children,
  iconLabel,
  title,
  message,
  confirmLabel = t('Confirm'),
  onConfirm,
  variant = 'secondary',
  confirmVariant = 'danger',
  size,
  icon,
  disabled,
  loading,
}: {
  children?: ReactNode;
  /** Only the icon is shown; this says what the button does, and to what. */
  iconLabel?: string;
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  onConfirm: () => void | Promise<unknown>;
  variant?: ButtonVariant;
  confirmVariant?: ButtonVariant;
  size?: 'sm' | 'md';
  icon?: ReactNode;
  disabled?: boolean;
  loading?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <>
      {iconLabel ? (
        <IconButton label={iconLabel} disabled={disabled || loading} onClick={() => setOpen(true)}>
          {icon}
        </IconButton>
      ) : (
        <Button variant={variant} size={size} icon={icon} disabled={disabled} loading={loading} onClick={() => setOpen(true)}>
          {children}
        </Button>
      )}
      <Modal
        open={open}
        onOpenChange={setOpen}
        title={title}
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t('Cancel')}
            </Button>
            <Button
              variant={confirmVariant}
              loading={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onConfirm();
                  setOpen(false);
                } catch {
                  // the caller reports the error (toast); keep the dialog open
                } finally {
                  setBusy(false);
                }
              }}
            >
              {confirmLabel}
            </Button>
          </>
        }
      >
        <div className="confirm-text">{message}</div>
      </Modal>
    </>
  );
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

export function Tabs({
  tabs,
  value,
  onValueChange,
  defaultValue,
}: {
  tabs: { value: string; label: ReactNode; content: ReactNode; hidden?: boolean }[];
  value?: string;
  onValueChange?: (v: string) => void;
  defaultValue?: string;
}) {
  const visible = tabs.filter((entry) => !entry.hidden);
  // Own the selection so the active tab can be the single tab stop. Radix makes the list itself
  // focusable until a tab has been focused, which left an invisible stop (the list has no ring).
  const [inner, setInner] = useState(defaultValue ?? visible[0]?.value);
  const current = value ?? inner;
  const stop = visible.some((entry) => entry.value === current) ? current : visible[0]?.value;
  return (
    <RTabs.Root
      className="tabs"
      value={current}
      onValueChange={(v) => {
        setInner(v);
        onValueChange?.(v);
      }}
    >
      <RTabs.List className="tab-list" aria-label={t('Sections')} tabIndex={-1}>
        {visible.map((entry) => (
          <RTabs.Trigger key={entry.value} value={entry.value} className="tab" tabIndex={entry.value === stop ? 0 : -1}>
            {entry.label}
          </RTabs.Trigger>
        ))}
      </RTabs.List>
      {visible.map((entry) => (
        <RTabs.Content key={entry.value} value={entry.value} className="tab-panel">
          {entry.content}
        </RTabs.Content>
      ))}
    </RTabs.Root>
  );
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

export function Badge({
  children,
  tone = 'neutral',
  title,
  className,
}: {
  children: ReactNode;
  tone?: 'neutral' | 'good' | 'bad' | 'warn' | 'info' | 'accent' | 'muted';
  title?: string;
  className?: string;
}) {
  return (
    <span className={cx('badge', `badge-${tone}`, className)} title={title}>
      {children}
    </span>
  );
}

export function Tags({ tags }: { tags: readonly string[] | null | undefined }) {
  if (!tags || tags.length === 0) return <span className="muted">—</span>;
  return (
    <span className="tags">
      {tags.map((txt) => (
        <span key={txt} className="tag">
          {txt}
        </span>
      ))}
    </span>
  );
}

export function InlineError({ error }: { error: unknown }) {
  if (!error) return null;
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div className="inline-error" role="alert">
      {msg}
    </div>
  );
}
