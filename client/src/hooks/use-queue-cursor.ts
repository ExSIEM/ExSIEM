/**
 * The keyboard cursor over a queue, stored as the row's id — not its index.
 *
 * Both queues kept `cursor` as a row index and reset it only on a page or
 * filter change. But the rows reorder under the index for other reasons:
 * after `a` the rescored case list re-sorts and the index now points at a
 * different case, so Enter opened one the analyst never looked at; the
 * offense queue orders by lastUpdated, so `i` on a row moved it to the top
 * and left the cursor on whatever slid into its slot.
 *
 * The hook stores the id of the row under the cursor and derives the index
 * from the current list on every render. The pages keep their index-based
 * code (`cursor` is still a number, `setCursor` still takes an index or an
 * updater), so j/k/Enter/a/i/x read exactly as before; only the storage
 * changed. A row that leaves the list (closed, filtered out) reads as -1,
 * and the next `j` starts from the top.
 */
import { useCallback, useRef, useState } from "react";

/** Index of `cursorId` in `ids`, or -1 when nothing (or something no longer listed) is under the cursor. */
export function cursorIndexFor(ids: readonly string[], cursorId: string | null): number {
  if (cursorId === null) return -1;
  return ids.indexOf(cursorId);
}

/** The id at `index`, or null for a cleared / out-of-range cursor. */
export function cursorIdAt(ids: readonly string[], index: number): string | null {
  return index < 0 ? null : (ids[index] ?? null);
}

export function useQueueCursor(ids: readonly string[]): {
  /** The row index under the cursor in the CURRENT list, -1 for none. */
  cursor: number;
  cursorId: string | null;
  /** Index-based, like the useState setter it replaces: a number or an updater over the current index. */
  setCursor: (next: number | ((i: number) => number)) => void;
} {
  const [cursorId, setCursorId] = useState<string | null>(null);
  const cursor = cursorIndexFor(ids, cursorId);
  // Refs so the setter's identity is stable (it sits in effect dependency
  // lists) while an updater still sees the latest index and list.
  const cursorRef = useRef(cursor);
  cursorRef.current = cursor;
  const idsRef = useRef(ids);
  idsRef.current = ids;
  const setCursor = useCallback((next: number | ((i: number) => number)) => {
    const idx = typeof next === "function" ? next(cursorRef.current) : next;
    setCursorId(cursorIdAt(idsRef.current, idx));
  }, []);
  return { cursor, cursorId, setCursor };
}
