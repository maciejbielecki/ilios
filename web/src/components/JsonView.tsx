import { Fragment, type ReactNode } from 'react';
import { CopyButton } from './ui';
import { t } from '../i18n';

function render(v: unknown, indent: number): ReactNode {
  const pad = '  '.repeat(indent);
  if (v === null) return <span className="j-null">null</span>;
  if (typeof v === 'string') return <span className="j-str">{JSON.stringify(v)}</span>;
  if (typeof v === 'number') return <span className="j-num">{String(v)}</span>;
  if (typeof v === 'boolean') return <span className="j-bool">{String(v)}</span>;
  if (Array.isArray(v)) {
    if (v.length === 0) return '[]';
    return (
      <>
        {'[\n'}
        {v.map((x, i) => (
          <Fragment key={i}>
            {pad}
            {'  '}
            {render(x, indent + 1)}
            {i < v.length - 1 ? ',' : ''}
            {'\n'}
          </Fragment>
        ))}
        {pad}
        {']'}
      </>
    );
  }
  if (typeof v === 'object') {
    const entries = Object.entries(v as Record<string, unknown>);
    if (entries.length === 0) return '{}';
    return (
      <>
        {'{\n'}
        {entries.map(([k, x], i) => (
          <Fragment key={k}>
            {pad}
            {'  '}
            <span className="j-key">{JSON.stringify(k)}</span>
            {': '}
            {render(x, indent + 1)}
            {i < entries.length - 1 ? ',' : ''}
            {'\n'}
          </Fragment>
        ))}
        {pad}
        {'}'}
      </>
    );
  }
  return String(v);
}

/** Read-only, syntax-coloured JSON with a copy button. Values are rendered as text (no HTML). */
export function JsonView({ value, maxHeight = 480 }: { value: unknown; maxHeight?: number | string }) {
  return (
    <div className="json-view">
      <div className="json-tools">
        <CopyButton value={JSON.stringify(value, null, 2)} label={t('Copy JSON')} />
      </div>
      <pre className="code" style={{ maxHeight }}>
        <code>{render(value, 0)}</code>
      </pre>
    </div>
  );
}

export function CodeBlock({ children, copy, maxHeight = 360 }: { children: string; copy?: boolean; maxHeight?: number | string }) {
  return (
    <div className="json-view">
      {copy ? (
        <div className="json-tools">
          <CopyButton value={children} />
        </div>
      ) : null}
      <pre className="code" style={{ maxHeight, paddingRight: copy ? 44 : undefined }}>
        <code>{children}</code>
      </pre>
    </div>
  );
}
