/**
 * Log Search's cross-tenant sweep: the tenant picker, and the panel that names
 * the tenants a sweep did not reach.
 *
 * The picker used to stop at a hard-coded twenty tenants and silently ignore
 * the next tick. The limit now scales with the deployment —
 * 20 per data node (server/lib/sweepRunner.ts) — so the picker reads the number
 * the server enforces, says how it was computed ("20 per data node × 2: this
 * server + 1 database node") and what raises it, and stops AT it, visibly: a
 * tenant past the limit is a disabled box under a note that says why, and
 * "Select all" selects up to the limit and says so. A filter box keeps the list
 * usable with hundreds of tenants.
 *
 * A sweep with more tenants than its time budget could reach answers with
 * those tenants named as "not searched — time budget reached". The panel
 * offers "Search the remaining N tenants", which the page merges into the same
 * view (shared/sweep.ts mergeSweepResults).
 *
 * #StumpIndustriesLLC;)
 */
import { useState } from "react";
import { AlertTriangle, Building2, Clock, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { DEFAULT_SWEEP_TENANTS_PER_NODE, notSearchedLabel, type SweepCapacity } from "@shared/sweep";

export interface TenantOption { id: string; name: string }

/** `selected` plus `candidates`, in order, stopping at `limit` — never past it. */
export function selectUpTo(selected: ReadonlySet<string>, candidates: ReadonlyArray<TenantOption>, limit: number): Set<string> {
  const next = new Set(selected);
  for (const t of candidates) {
    if (next.has(t.id)) continue;
    if (next.size >= limit) break;
    next.add(t.id);
  }
  return next;
}

/** The options whose name or id contains `filter` (case-insensitive). */
export function filterTenantOptions(options: ReadonlyArray<TenantOption>, filter: string): TenantOption[] {
  const f = filter.trim().toLowerCase();
  return f ? options.filter((t) => t.name.toLowerCase().includes(f) || t.id.toLowerCase().includes(f)) : [...options];
}

/** The most tenants one sweep may name, as the page knows it: the server's number once it has answered. */
export function sweepLimitOf(capacity: SweepCapacity | null | undefined): number {
  return capacity?.limit ?? DEFAULT_SWEEP_TENANTS_PER_NODE;
}

interface PickerProps {
  options: ReadonlyArray<TenantOption>;
  selected: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  capacity: SweepCapacity | null | undefined;
}

/** The picker's contents — rendered inside the popover, and on its own by tests. */
export function SweepTenantPickerBody({ options, selected, onChange, capacity, filter, onFilter }: PickerProps & { filter: string; onFilter: (f: string) => void }) {
  const limit = sweepLimitOf(capacity);
  const visible = filterTenantOptions(options, filter);
  const atLimit = selected.size >= limit;
  const unselectedShown = visible.filter((t) => !selected.has(t.id)).length;
  const selectAllTruncates = selected.size + unselectedShown > limit;
  return (
    <div className="space-y-2">
      <div>
        <p className="text-xs font-medium" data-testid="sweep-limit">Sweep up to {limit} tenants at once</p>
        <p className="text-[11px] text-muted-foreground" data-testid="sweep-limit-explanation">
          {capacity ? capacity.explanation : "Reading this deployment's limit…"}
        </p>
      </div>
      <Input
        value={filter}
        onChange={(e) => onFilter(e.target.value)}
        placeholder={`Filter ${options.length} tenant${options.length === 1 ? "" : "s"}…`}
        aria-label="Filter tenants"
        className="h-8 text-sm"
        data-testid="input-filter-tenants"
      />
      <div className="flex items-center gap-2">
        <Button
          size="sm" variant="secondary" className="h-7 px-2 text-xs"
          disabled={atLimit || unselectedShown === 0}
          onClick={() => onChange(selectUpTo(selected, visible, limit))}
          data-testid="button-select-all-tenants"
          title={selectAllTruncates ? `Selects the first ${Math.max(0, limit - selected.size)} — this deployment sweeps at most ${limit} tenants per query` : undefined}
        >
          {filter.trim() ? "Select all shown" : "Select all"}{selectAllTruncates ? ` (up to ${limit})` : ""}
        </Button>
        <Button
          size="sm" variant="ghost" className="h-7 px-2 text-xs"
          disabled={selected.size === 0}
          onClick={() => onChange(new Set())}
          data-testid="button-clear-tenants"
        >
          Clear
        </Button>
        <span className="ml-auto text-[11px] text-muted-foreground" data-testid="sweep-selected-count">{selected.size} of {limit}</span>
      </div>
      {atLimit && (
        <p role="status" className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-800 dark:text-amber-300" data-testid="sweep-limit-reached">
          {selected.size > limit
            ? `${selected.size} selected — more than the ${limit} this deployment sweeps per query, so the sweep would be refused. Clear some.`
            : `Limit reached: ${limit} tenants per sweep on this deployment${options.length > limit ? ` — ${options.length - selected.size} not selected` : ""}.`}
          {capacity ? ` ${capacity.howToRaise}` : ""}
        </p>
      )}
      <div className="max-h-64 space-y-1 overflow-y-auto pr-1" role="group" aria-label="Tenants to sweep" data-testid="sweep-tenant-options">
        {visible.map((t) => {
          const checked = selected.has(t.id);
          const blocked = !checked && atLimit;
          return (
            <label
              key={t.id}
              className={`flex items-center gap-2 text-sm ${blocked ? "cursor-not-allowed opacity-50" : "cursor-pointer"}`}
              title={blocked ? `Limit reached — ${limit} tenants per sweep on this deployment` : undefined}
            >
              <Checkbox
                checked={checked}
                disabled={blocked}
                onCheckedChange={(on) => {
                  if (on) onChange(selectUpTo(selected, [t], limit));
                  else { const next = new Set(selected); next.delete(t.id); onChange(next); }
                }}
                aria-label={`Include tenant ${t.name}`}
              />
              <span className="truncate">{t.name}</span>
            </label>
          );
        })}
        {visible.length === 0 && <p className="text-xs text-muted-foreground">No tenant matches “{filter}”.</p>}
      </div>
    </div>
  );
}

/** The "Choose tenants…" button and its popover. */
export function SweepTenantPicker(props: PickerProps) {
  const [filter, setFilter] = useState("");
  const limit = sweepLimitOf(props.capacity);
  const over = props.selected.size > limit;
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          className={`shrink-0 ${over ? "border-amber-500 text-amber-700 dark:text-amber-400" : ""}`}
          data-testid="button-pick-tenants"
          title={props.capacity ? `Up to ${limit} tenants per sweep: ${props.capacity.explanation}` : undefined}
        >
          <Building2 className="h-4 w-4 mr-1" />
          {props.selected.size}/{limit}
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-80 p-3" align="start">
        <SweepTenantPickerBody {...props} filter={filter} onFilter={setFilter} />
      </PopoverContent>
    </Popover>
  );
}

/** How many names the panel spells out before "and N more". */
const NAMES_SHOWN = 12;

/** The tenants a sweep did not reach, and the action that searches exactly those. */
export function SweepNotSearchedPanel({ notSearched, total, onSearchRemaining, pending }: {
  notSearched: ReadonlyArray<{ tenantId: string; tenantName: string; reason: string }>;
  total: number;
  onSearchRemaining: () => void;
  pending: boolean;
}) {
  const n = notSearched.length;
  if (n === 0) return null;
  const names = notSearched.map((t) => t.tenantName);
  return (
    <div className="px-4 py-3" data-testid="sweep-not-searched">
      <div className="flex items-start gap-2">
        <Clock className="h-5 w-5 mt-0.5 text-red-600 dark:text-red-400 shrink-0" aria-hidden />
        <div className="text-sm space-y-2">
          <p className="font-semibold text-red-800 dark:text-red-300">
            {n} of {total} tenant{total === 1 ? "" : "s"} {notSearchedLabel(notSearched[0].reason)}.
          </p>
          <p className="text-red-700 dark:text-red-400">
            The sweep stops starting tenants when its time budget runs out, so that it answers before the request is cut off.
            These tenants have <strong>no result yet — not a zero result</strong>.
          </p>
          <p className="text-xs text-muted-foreground" title={names.join("\n")} data-testid="sweep-not-searched-names">
            Not searched: {names.slice(0, NAMES_SHOWN).join(", ")}{n > NAMES_SHOWN ? ` and ${n - NAMES_SHOWN} more` : ""}
          </p>
          <div className="flex items-center gap-2">
            <Button size="sm" onClick={onSearchRemaining} disabled={pending} data-testid="button-search-remaining">
              {pending ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <AlertTriangle className="h-3.5 w-3.5 mr-1" />}
              Search the remaining {n} tenant{n === 1 ? "" : "s"}
            </Button>
            <span className="text-[11px] text-muted-foreground">Their results are added to this view.</span>
          </div>
        </div>
      </div>
    </div>
  );
}
