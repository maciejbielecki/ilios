// Which optional columns of a list fit its own box. Every column has a nominal width (what it measured with real
// content: padding included); the first column (the name) grows into what is left and truncates. Columns are taken in
// priority order while the sum still fits, with a margin, so the table is never wider than its box.

export interface ColumnWidth {
  id: string;
  /** Nominal (worst-case content) width in px, padding included. */
  width: number;
}

export const FIT_MARGIN = 24;

/** The ids that fit `listWidth`, in priority order; `null` when the width is not known (show everything). */
export function fitColumns(order: readonly ColumnWidth[], nameMin: number, listWidth: number | null | undefined): Set<string> | null {
  if (!listWidth) return null;
  const chosen = new Set<string>();
  let used = nameMin + FIT_MARGIN;
  for (const c of order) {
    if (used + c.width > listWidth) break;
    used += c.width;
    chosen.add(c.id);
  }
  return chosen;
}

/** The summed nominal widths of the chosen columns, with the name's minimum: what the table needs at least. */
export function neededWidth(order: readonly ColumnWidth[], nameMin: number, chosen: ReadonlySet<string> | null): number {
  return nameMin + order.filter((c) => !chosen || chosen.has(c.id)).reduce((n, c) => n + c.width, 0);
}
