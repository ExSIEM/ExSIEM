/**
 * What a bulk action on the alerts page can act on.
 *
 * Two things went wrong with the selection. It survived a filter change: the
 * list refetched for a new status or search, the visible-count reset, and
 * the ticked ids stayed — so "3 alerts selected" sat over a list that showed
 * none of them, and bulk Close closed rows the analyst could no longer see.
 * And "select all" ticked every loaded row, which after a few Load-more pages
 * exceeds the server's limit of 500 ids per bulk request, so the action came
 * back 400 with nothing done.
 *
 * Both are pure set arithmetic, kept here so a test can run them without a
 * browser.
 */

/** The most ids one bulk alert request may carry — mirrors BULK_ALERT_MAX in server/routes.ts. */
export const BULK_ALERT_MAX = 500;

/**
 * The selection narrowed to the ids that are still in the list. Returns the
 * SAME set when nothing was dropped, so a refetch that changes nothing does
 * not re-render every row.
 */
export function retainVisibleSelection(selected: ReadonlySet<string>, visibleIds: Iterable<string>): Set<string> {
  if (selected.size === 0) return selected as Set<string>;
  const visible = new Set(visibleIds);
  let dropped = false;
  const kept = new Set<string>();
  for (const id of selected) {
    if (visible.has(id)) kept.add(id);
    else dropped = true;
  }
  return dropped ? kept : (selected as Set<string>);
}

export interface SelectAllResult {
  ids: Set<string>;
  /** True when the list held more than `max` and only the first `max` were taken. */
  capped: boolean;
  total: number;
}

/** Select the whole list, up to what one bulk request can carry — the first `max`, in list order. */
export function selectAllWithin(ids: readonly string[], max: number = BULK_ALERT_MAX): SelectAllResult {
  const capped = ids.length > max;
  return { ids: new Set(capped ? ids.slice(0, max) : ids), capped, total: ids.length };
}

/** Whether the "select all" box should read as checked: everything selectable is selected. */
export function allSelectableSelected(selectedCount: number, total: number, max: number = BULK_ALERT_MAX): boolean {
  return total > 0 && selectedCount >= Math.min(total, max);
}
