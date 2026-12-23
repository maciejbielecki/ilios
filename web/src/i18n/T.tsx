import { Fragment, type ReactNode } from 'react';
import { t, tn } from '.';

type Tags = Record<string, (content: ReactNode) => ReactNode>;
type Nodes = Record<string, ReactNode>;

/** Puts elements where the sentence has `<name>…</name>`, `<name/>` or `{name}`. Unknown marks stay text. */
function build(text: string, values: Nodes, tags: Tags): ReactNode[] {
  const out: ReactNode[] = [];
  const mark = /<(\w+)\/>|<(\w+)>([\s\S]*?)<\/\2>|\{(\w+)\}/g;
  let at = 0;
  let last = 0;
  const push = (node: ReactNode) => out.push(<Fragment key={at++}>{node}</Fragment>);
  for (let m = mark.exec(text); m; m = mark.exec(text)) {
    const [whole, alone, pair, content, value] = m;
    const tag = alone ?? pair;
    if (tag ? !(tag in tags) : !(value! in values)) continue;
    if (m.index > last) push(text.slice(last, m.index));
    if (tag) push(tags[tag]!(content === undefined ? null : build(content, values, tags)));
    else push(values[value!]);
    last = m.index + whole.length;
  }
  if (last < text.length) push(text.slice(last));
  return out;
}

/**
 * A sentence that contains links, bold parts or other elements, translated as a whole:
 *
 *   <T text="Open <a>the settings</a> of {name}." tags={{ a: (c) => <Link to="/settings">{c}</Link> }} values={{ name }} />
 */
export function T({ text, values = {}, tags = {} }: { text: string; values?: Nodes; tags?: Tags }) {
  return <>{build(t(text), values, tags)}</>;
}

/** The same for a sentence with a count (`{n}`). */
export function TN({ n, one, other, values = {}, tags = {} }: { n: number | null | undefined; one: string; other: string; values?: Nodes; tags?: Tags }) {
  return <>{build(tn(n, one, other), values, tags)}</>;
}
