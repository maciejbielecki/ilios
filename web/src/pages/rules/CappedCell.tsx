// A table cell value that never makes its column wider than `max` px: one line, cut with an ellipsis,
// the full text in the title (pass `title` when the children are not plain text).

import type { ReactNode } from 'react';

export function CappedCell({ children, max, title, mono }: { children: ReactNode; max: number; title?: string; mono?: boolean }) {
  return (
    <span
      className={mono ? 'mono' : undefined}
      title={title ?? (typeof children === 'string' ? children : undefined)}
      style={{ display: 'block', maxWidth: max, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
    >
      {children}
    </span>
  );
}
