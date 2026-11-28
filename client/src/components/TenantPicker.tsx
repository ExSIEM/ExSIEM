/**
 * The tenant picker — one way to choose tenants, on every page that asks.
 *
 * An MSSP has hundreds of tenants. A dropdown of them is a list to scroll: no
 * search, one choice at a time, and nothing that says which are chosen without
 * opening it again. Pages that needed a tenant each grew their own (a Select
 * on the alert, offense and case lists; another on the log-source form; a
 * third for a tenant's parent), and each stopped being usable at a different
 * size.
 *
 * This is the one they share. A search box that is always there and matches
 * the name, the id and every tenant on the path above ("emea" finds every
 * tenant under EMEA); a row per tenant with a tick, so what is chosen is read
 * off the list; "Select all shown" and "Clear" for many at once; what is
 * already chosen kept at the top; and a count. `mode="single"` is the same
 * list where a click chooses and closes.
 *
 * Nothing here knows which tenants a user may see — the page passes the
 * options the server gave it.
 *
 * #StumpIndustriesLLC;)
 */
import { useMemo, useState, type ReactNode } from "react";
import { Building2, Check, ChevronsUpDown, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

export interface TenantChoice {
  id: string;
  name: string;
  /** The tenants above this one, outermost first — shown under the name and searched. */
  path?: ReadonlyArray<string>;
  /** A short note beside the name: a count, "triage", "this tenant". */
  hint?: string;
  /** Listed, but not choosable — with the reason as its tooltip. */
  disabledReason?: string;
}

/** The choices whose name, id, hint or path contains every word of `query` (case-insensitive). */
export function searchTenantChoices(options: ReadonlyArray<TenantChoice>, query: string): TenantChoice[] {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [...options];
  return options.filter((t) => {
    const hay = `${t.name} ${t.id} ${t.hint ?? ""} ${(t.path ?? []).join(" ")}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

/** Chosen first, then the rest — each in the order the page gave. Only when not searching: a search keeps its own order. */
export function chosenFirst(options: ReadonlyArray<TenantChoice>, selected: ReadonlySet<string>): TenantChoice[] {
  return [...options.filter((t) => selected.has(t.id)), ...options.filter((t) => !selected.has(t.id))];
}

/** `selected` with every choosable option of `shown` added. */
export function withAllShown(selected: ReadonlySet<string>, shown: ReadonlyArray<TenantChoice>): Set<string> {
  const next = new Set(selected);
  for (const t of shown) if (!t.disabledReason) next.add(t.id);
  return next;
}

/** `selected` with every option of `shown` removed — "Clear" while searching clears what the search shows. */
export function withoutShown(selected: ReadonlySet<string>, shown: ReadonlyArray<TenantChoice>): Set<string> {
  const next = new Set(selected);
  for (const t of shown) next.delete(t.id);
  return next;
}

interface BodyProps {
  options: ReadonlyArray<TenantChoice>;
  selected: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  mode?: "multi" | "single";
  query: string;
  onQuery: (q: string) => void;
  /** Rows above the tenants that are not tenants: "All tenants", "None — top-level". */
  extra?: ReadonlyArray<{ id: string; label: string }>;
  /** What the list is for, for a screen reader: "Tenants to import into". */
  label?: string;
  /** What one row is called. The same list chooses rules and parsers for a pack. */
  noun?: string;
  /** The page already searched (on the server): show `options` as given, and count against `total`. */
  prefiltered?: boolean;
  total?: number;
  /** Replaces "Select all": the page selects everything its search matches, not only the rows loaded. */
  onSelectAll?: () => void;
}

/** The picker's contents — inside the popover, inline in a dialog, and on its own in tests. */
export function TenantPickerBody({ options, selected, onChange, mode = "multi", query, onQuery, extra = [], label = "Tenants", noun = "tenant", prefiltered = false, total, onSelectAll }: BodyProps) {
  const all = total ?? options.length;
  const searching = query.trim().length > 0;
  const shown = useMemo(
    () => (prefiltered ? [...options] : searching ? searchTenantChoices(options, query) : mode === "multi" ? chosenFirst(options, selected) : [...options]),
    // `selected` only reorders when not searching, and only in multi mode.
    [options, query, searching, mode, selected, prefiltered],
  );
  const choosable = shown.filter((t) => !t.disabledReason);
  const allShownChosen = choosable.length > 0 && choosable.every((t) => selected.has(t.id));
  const shownChosen = shown.filter((t) => selected.has(t.id)).length;
  const pick = (id: string) => {
    if (mode === "single") { onChange(new Set([id])); return; }
    const next = new Set(selected);
    if (next.has(id)) next.delete(id); else next.add(id);
    onChange(next);
  };
  return (
    <div className="min-w-0 space-y-2" data-testid="tenant-picker">
      <div className="relative">
        <Input
          value={query}
          onChange={(e) => onQuery(e.target.value)}
          placeholder={noun === "tenant" ? `Search ${all} tenant${all === 1 ? "" : "s"} by name, id or parent…` : `Search ${all} ${noun}${all === 1 ? "" : "s"}…`}
          aria-label={`Search ${noun}s`}
          className="h-8 pr-7 text-sm"
          autoFocus
          data-testid="tenant-picker-search"
        />
        {searching && (
          <button type="button" onClick={() => onQuery("")} aria-label="Clear search" className="absolute right-1.5 top-1.5 rounded p-0.5 text-muted-foreground hover:text-foreground" data-testid="tenant-picker-search-clear">
            <X className="h-4 w-4" />
          </button>
        )}
      </div>
      {mode === "multi" && (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <Button type="button" size="sm" variant="secondary" className="h-7 px-2 text-xs" disabled={choosable.length === 0 || (allShownChosen && !(onSelectAll && all > shown.length))}
            onClick={() => (onSelectAll ? onSelectAll() : onChange(withAllShown(selected, shown)))} data-testid="tenant-picker-select-all">
            {onSelectAll ? `Select all ${all}${searching ? " matching" : ""}` : searching ? `Select all ${choosable.length} shown` : `Select all ${choosable.length}`}
          </Button>
          <Button type="button" size="sm" variant="ghost" className="h-7 px-2 text-xs" disabled={searching ? shownChosen === 0 : selected.size === 0}
            onClick={() => onChange(searching ? withoutShown(selected, shown) : new Set())} data-testid="tenant-picker-clear">
            {searching ? "Clear shown" : "Clear"}
          </Button>
          <span className="ml-auto text-[11px] text-muted-foreground" data-testid="tenant-picker-count">
            {selected.size} of {all} selected{searching || all > shown.length ? ` · ${shown.length} shown` : ""}
          </span>
        </div>
      )}
      <div className="max-h-72 overflow-y-auto rounded border border-border" role="listbox" aria-label={label} aria-multiselectable={mode === "multi"} data-testid="tenant-picker-options">
        {!searching && extra.map((x) => {
          const on = selected.has(x.id);
          return (
            <button type="button" key={x.id} role="option" aria-selected={on} onClick={() => onChange(new Set([x.id]))}
              className={`flex w-full items-center gap-2 border-b border-border px-2 py-1.5 text-left text-sm hover:bg-muted ${on ? "bg-muted/60 font-medium" : ""}`}
              data-testid={`tenant-picker-extra-${x.id}`}>
              <span className="flex h-4 w-4 shrink-0 items-center justify-center">{on && <Check className="h-4 w-4 text-primary" />}</span>
              <span className="truncate">{x.label}</span>
            </button>
          );
        })}
        {shown.map((t) => {
          const on = selected.has(t.id);
          const off = !!t.disabledReason;
          return (
            <button type="button" key={t.id} role="option" aria-selected={on} aria-disabled={off} disabled={off} title={t.disabledReason}
              onClick={() => pick(t.id)}
              className={`flex w-full items-center gap-2 px-2 py-1.5 text-left text-sm ${off ? "cursor-not-allowed opacity-50" : "hover:bg-muted"} ${on ? "bg-muted/60" : ""}`}
              data-testid={`tenant-picker-option-${t.id}`} data-selected={on ? "true" : "false"}>
              {mode === "single"
                // One choice: a tick beside it, and no box that would read as "tick several".
                ? <span className="flex h-4 w-4 shrink-0 items-center justify-center">{on && <Check className="h-4 w-4 text-primary" />}</span>
                : <span className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border ${on ? "border-primary bg-primary text-primary-foreground" : "border-muted-foreground/40"}`}>{on && <Check className="h-3 w-3" />}</span>}
              <span className="min-w-0 flex-1">
                <span className="block truncate">{t.name}</span>
                {t.path && t.path.length > 0 && <span className="block truncate text-[11px] text-muted-foreground">{t.path.join(" › ")}</span>}
              </span>
              {t.hint && <span className="shrink-0 text-[11px] text-muted-foreground">{t.hint}</span>}
            </button>
          );
        })}
        {shown.length === 0 && (
          <p className="px-2 py-3 text-xs text-muted-foreground" data-testid="tenant-picker-empty">
            {all === 0 && !searching ? `No ${noun}s to choose from.` : `No ${noun} matches “${query.trim()}”.`}
          </p>
        )}
      </div>
    </div>
  );
}

interface PickerProps extends Omit<BodyProps, "query" | "onQuery"> {
  /** What the closed button says when nothing is chosen. */
  placeholder?: string;
  className?: string;
  testId?: string;
  align?: "start" | "center" | "end";
  icon?: ReactNode;
}

/** What the closed button says: the one name, "3 tenants", or the placeholder. */
export function tenantPickerSummary(options: ReadonlyArray<TenantChoice>, selected: ReadonlySet<string>, placeholder: string, extra: ReadonlyArray<{ id: string; label: string }> = []): string {
  if (selected.size === 0) return placeholder;
  if (selected.size === 1) {
    const [id] = [...selected];
    return extra.find((x) => x.id === id)?.label ?? options.find((t) => t.id === id)?.name ?? placeholder;
  }
  return `${selected.size} tenants`;
}

/** The button and its popover. In single mode a choice closes it. */
export function TenantPicker({ placeholder = "Choose tenants…", className, testId, align = "start", icon, ...body }: PickerProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const single = body.mode === "single";
  return (
    <Popover open={open} onOpenChange={(o) => { setOpen(o); if (!o) setQuery(""); }}>
      <PopoverTrigger asChild>
        <Button type="button" variant="outline" role="combobox" aria-expanded={open} aria-label={body.label ?? "Tenants"}
          className={`justify-between gap-2 font-normal ${className ?? ""}`} data-testid={testId ?? "tenant-picker-button"}>
          <span className="flex min-w-0 items-center gap-1.5">
            {icon ?? <Building2 className="h-4 w-4 shrink-0 text-muted-foreground" />}
            <span className="truncate">{tenantPickerSummary(body.options, body.selected, placeholder, body.extra)}</span>
          </span>
          <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-80 p-3" align={align}>
        <TenantPickerBody {...body} query={query} onQuery={setQuery}
          onChange={(next) => { body.onChange(next); if (single) { setOpen(false); setQuery(""); } }} />
      </PopoverContent>
    </Popover>
  );
}
