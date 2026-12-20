// The Summary sentence of a tab belongs above the page guide and the tab list (header → Summary → guide → tabs), but
// it depends on the active tab's data. The page renders an empty slot there; a tab fills it through a portal.

import { createContext, useContext, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

const Slot = createContext<HTMLElement | null>(null);

/** Put once on the page, where the summary goes. Wrap the page so tabs can reach it. */
export function SummarySlotProvider({ children }: { children: (slot: ReactNode) => ReactNode }) {
  const [el, setEl] = useState<HTMLElement | null>(null);
  return <Slot.Provider value={el}>{children(<div ref={setEl} className="summary-slot" />)}</Slot.Provider>;
}

/** Renders `children` in the page's summary slot (nothing until the slot exists). */
export function InSummarySlot({ children }: { children: ReactNode }) {
  const el = useContext(Slot);
  return el ? createPortal(children, el) : null;
}

/** Without a provider (a tab rendered on its own) the summary stays where it is. */
export function useHasSlot(): boolean {
  return useContext(Slot) !== null;
}
