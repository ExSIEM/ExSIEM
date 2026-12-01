/**
 * GlobalSearch — the top-bar search box and its ⌘K / Ctrl+K command palette.
 *
 * ExSIEM has ~90 routed pages spread across ten sidebar sections; scrolling the
 * sidebar to find "Suppression Rules" is slower than typing "supp". This palette
 * searches the whole navigation catalog by title, synonym, description and URL
 * (see lib/navigation.ts + lib/searchIndex.ts), so "cve" reaches Vulnerabilities
 * and "saml" reaches Single sign-on without knowing which section they live in.
 *
 * Two rules it holds to:
 *   • Never offer a page the user's role can't open — results are filtered by
 *     the stricter of the sidebar role and the page's own RoleGuard.
 *   • Free text that isn't a page name still goes somewhere useful: the last
 *     group hands the query to Log Search (which runs it) or ExQL (which
 *     pre-fills it).
 *
 * #StumpIndustriesLLC;)
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { useLocation } from "wouter";
import { Search, CornerDownLeft, FileSearch, Terminal, Clock, Briefcase, ShieldAlert } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import {
  recordQueryable, caseHitsUrl, offenseHitsUrl, caseHref, offenseHref, RECORD_DEBOUNCE_MS,
  type CaseHit, type OffenseHit,
} from "@/lib/paletteRecords";
import { cn } from "@/lib/utils";
import { useRole } from "@/hooks/useRole";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import {
  searchCatalog,
  loadRecents,
  pushRecent,
  loadRecentRecords,
  pushRecentRecord,
  classifyObservable,
  OBSERVABLE_LABEL,
  type RecentRecord,
} from "@/lib/searchIndex";
import type { CatalogEntry } from "@/lib/navigation";

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || "");

interface DataAction {
  key: string;
  icon: React.ElementType;
  label: string;
  hint: string;
  href: string;
}

/** Actions that hand the raw query to a page that can actually run it. */
function buildDataActions(query: string, canRunSearches: boolean): DataAction[] {
  const q = query.trim();
  if (!canRunSearches || q.length < 2) return [];

  const kind = classifyObservable(q);
  const subject = kind === "text" ? `"${q}"` : `${OBSERVABLE_LABEL[kind]} ${q}`;
  const encoded = encodeURIComponent(q);

  return [
    {
      key: "log-search",
      icon: FileSearch,
      label: `Search logs for ${subject}`,
      hint: "Runs the search",
      href: `/log-search?q=${encoded}`,
    },
    {
      key: "exql",
      icon: Terminal,
      label: `Open ExQL Explorer with ${subject}`,
      hint: "Pre-fills the query",
      href: `/exql?q=${encoded}`,
    },
  ];
}

export function GlobalSearch() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [recents, setRecents] = useState<string[]>(() => loadRecents());
  // Records opened from the palette live in their OWN list: pushing them into
  // the page list only evicted pages, since the Recent group resolves hrefs
  // against the catalogue and a /cases/<id> is not in it.
  const [recentRecords, setRecentRecords] = useState<RecentRecord[]>(() => loadRecentRecords());
  const { canAccess } = useRole();
  const [, navigate] = useLocation();

  // ⌘K / Ctrl+K from anywhere. Ignored while the user is typing into another
  // field only for the bare "/" shortcut — the modifier combo is unambiguous.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((prev) => !prev);
        return;
      }
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        // A page with its own "/" shortcut (cases.tsx, offenses.tsx — "jump to
        // the queue's own search box") registers its listener in the capture
        // phase specifically so it runs before this one and calls
        // preventDefault() first; honor that instead of opening the palette
        // on top of the field the page just focused.
        if (e.defaultPrevented) return;
        const el = document.activeElement as HTMLElement | null;
        const typing =
          el &&
          (el.tagName === "INPUT" ||
            el.tagName === "TEXTAREA" ||
            el.tagName === "SELECT" ||
            el.isContentEditable);
        if (typing) return;
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Reset the query each time the palette opens so it never reopens mid-thought.
  useEffect(() => {
    if (open) {
      setQuery("");
      setRecents(loadRecents());
      setRecentRecords(loadRecentRecords());
    }
  }, [open]);

  const hits = useMemo(
    () => searchCatalog(query, canAccess, recents),
    [query, canAccess, recents],
  );

  // With a query: group by sidebar section, sections ordered by their
  // best-scoring hit. With no query: "Recent" first, then everything else.
  const groups = useMemo<Array<[string, CatalogEntry[]]>>(() => {
    if (query.trim() === "") {
      const recent = hits.filter((h) => recents.includes(h.entry.href)).map((h) => h.entry);
      const rest = hits.filter((h) => !recents.includes(h.entry.href)).map((h) => h.entry);
      return [
        ...(recent.length ? ([["Recent", recent]] as Array<[string, CatalogEntry[]]>) : []),
        ...(rest.length ? ([["Jump to", rest]] as Array<[string, CatalogEntry[]]>) : []),
      ];
    }
    const bySection = new Map<string, CatalogEntry[]>();
    for (const hit of hits) {
      const list = bySection.get(hit.entry.section) ?? [];
      list.push(hit.entry);
      bySection.set(hit.entry.section, list);
    }
    return Array.from(bySection.entries());
  }, [hits, query, recents]);

  const dataActions = useMemo(
    () => buildDataActions(query, canAccess("analyst")),
    [query, canAccess],
  );

  // LIVE RECORD HITS. The catalogue is pages; these are the analyst's own
  // cases and offenses, asked of the two list routes once the typing pauses.
  // A word from a title is enough to open the record — the queue page and its
  // filter box used to be the only way there by name.
  const [settled, setSettled] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSettled(query), RECORD_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [query]);
  const askRecords = open && canAccess("analyst") && recordQueryable(settled);
  const caseHits = useQuery<CaseHit[]>({
    queryKey: [caseHitsUrl(settled)],
    queryFn: () => apiJson<CaseHit[]>(caseHitsUrl(settled)),
    enabled: askRecords,
    staleTime: 15_000,
  });
  const offenseHits = useQuery<OffenseHit[]>({
    queryKey: [offenseHitsUrl(settled)],
    queryFn: () => apiJson<OffenseHit[]>(offenseHitsUrl(settled)),
    enabled: askRecords,
    staleTime: 15_000,
  });
  const caseRows = askRecords && Array.isArray(caseHits.data) ? caseHits.data : [];
  const offenseRows = askRecords && Array.isArray(offenseHits.data) ? offenseHits.data : [];

  const go = useCallback((href: string) => {
    setRecents(pushRecent(href.split("?")[0]));
    setOpen(false);
    setQuery("");
    navigate(href);
  }, [navigate]);
  /** A record hit: remembered in the records list, then opened. */
  const goRecord = useCallback((record: RecentRecord) => {
    setRecentRecords(pushRecentRecord(record));
    setOpen(false);
    setQuery("");
    navigate(record.href);
  }, [navigate]);

  return (
    <>
      {/* Top-bar trigger — a real button, not a link, so ⌘K and the click
          open the same thing. */}
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Search ExSIEM"
        data-testid="global-search-trigger"
        className={cn(
          "flex items-center gap-2 px-3 h-7 rounded",
          "border border-gray-200 dark:border-white/10 bg-gray-100 dark:bg-white/[0.04]",
          "text-gray-500 dark:text-slate-400 text-xs cursor-pointer",
          "hover:border-gray-300 dark:hover:border-white/20 hover:bg-gray-200 dark:hover:bg-white/[0.07]",
          "focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500",
          "transition-colors select-none ml-2 md:w-72",
        )}
      >
        <Search className="h-3 w-3 shrink-0" />
        <span className="hidden md:inline truncate">Search pages, cases, offenses, logs…</span>
        <kbd className="hidden md:inline ml-auto shrink-0 rounded border border-gray-300 dark:border-white/15 bg-white dark:bg-white/[0.06] px-1.5 py-px font-mono text-[10px] text-gray-500 dark:text-slate-400">
          {isMac ? "⌘K" : "Ctrl K"}
        </kbd>
      </button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent
          hideCloseButton
          className="p-0 gap-0 max-w-xl top-[12%] translate-y-0 overflow-hidden"
          data-testid="global-search-dialog"
        >
          <DialogTitle className="sr-only">Search ExSIEM</DialogTitle>
          <Command shouldFilter={false} className="bg-white dark:bg-[#0b1220]">
            <CommandInput
              value={query}
              onValueChange={setQuery}
              placeholder="Search pages, cases, offenses, logs…"
              data-testid="global-search-input"
            />
            <CommandList className="max-h-[60vh]">
              {hits.length === 0 && dataActions.length === 0 && caseRows.length === 0 && offenseRows.length === 0 && (
                <CommandEmpty>
                  <span className="text-gray-500 dark:text-slate-400">
                    Nothing matches “{query.trim()}”.
                  </span>
                </CommandEmpty>
              )}

              {query.trim() === "" && recentRecords.length > 0 && (
                <CommandGroup heading="Recent records">
                  {recentRecords.map((r) => (
                    <CommandItem
                      key={`recent:${r.href}`}
                      value={`recent:${r.href}`}
                      onSelect={() => goRecord(r)}
                      className="cursor-pointer"
                      data-testid={`global-search-recent-record-${r.kind}`}
                    >
                      {r.kind === "case"
                        ? <Briefcase className="h-4 w-4 shrink-0 text-emerald-500 dark:text-emerald-400" />
                        : <ShieldAlert className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />}
                      <span className="truncate">{r.label}</span>
                      <span className="ml-auto flex shrink-0 items-center gap-1.5 font-mono text-[10px] text-gray-400 dark:text-slate-600">
                        <Clock className="h-3 w-3" />
                        <span className="hidden sm:inline">{r.href}</span>
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              )}

              {groups.map(([section, entries]) => (
                <CommandGroup key={section} heading={section}>
                  {entries.map((entry) => (
                    <CommandItem
                      key={entry.href}
                      value={`${entry.href}|${entry.label}`}
                      onSelect={() => go(entry.href)}
                      className="cursor-pointer"
                      data-testid={`global-search-result-${entry.href}`}
                    >
                      <entry.icon className="h-4 w-4 shrink-0 text-sky-500 dark:text-sky-400" />
                      <span className="flex flex-col min-w-0">
                        <span className="truncate">{entry.label}</span>
                        {entry.description && (
                          <span className="truncate text-[11px] text-gray-500 dark:text-slate-500">
                            {entry.description}
                          </span>
                        )}
                      </span>
                      <span className="ml-auto flex shrink-0 items-center gap-1.5 font-mono text-[10px] text-gray-400 dark:text-slate-600">
                        {recents.includes(entry.href) && <Clock className="h-3 w-3" />}
                        <span className="hidden sm:inline">{entry.href}</span>
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              ))}

              {caseRows.length > 0 && (
                <CommandGroup heading="Cases">
                  {caseRows.map((c) => (
                    <CommandItem
                      key={`case:${c.id}`}
                      value={`case:${c.id}`}
                      onSelect={() => goRecord({ kind: "case", href: caseHref(c.id), label: c.title })}
                      className="cursor-pointer"
                      data-testid={`global-search-case-${c.id}`}
                    >
                      <Briefcase className="h-4 w-4 shrink-0 text-emerald-500 dark:text-emerald-400" />
                      <span className="truncate">{c.title}</span>
                      <span className="ml-auto flex shrink-0 items-center gap-2 font-mono text-[10px] text-gray-400 dark:text-slate-500">
                        {c.severity && <span className="uppercase">{c.severity}</span>}
                        {c.status && <span>{String(c.status).replace("_", " ")}</span>}
                        {typeof c.triageScore === "number" && <span title="Triage score">{c.triageScore}</span>}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              )}

              {offenseRows.length > 0 && (
                <CommandGroup heading="Offenses">
                  {offenseRows.map((o) => (
                    <CommandItem
                      key={`offense:${o.id}`}
                      value={`offense:${o.id}`}
                      onSelect={() => goRecord({ kind: "offense", href: offenseHref(o.id), label: o.title })}
                      className="cursor-pointer"
                      data-testid={`global-search-offense-${o.id}`}
                    >
                      <ShieldAlert className="h-4 w-4 shrink-0 text-rose-500 dark:text-rose-400" />
                      <span className="truncate">{o.title}</span>
                      <span className="ml-auto flex shrink-0 items-center gap-2 font-mono text-[10px] text-gray-400 dark:text-slate-500">
                        {o.severity && <span className="uppercase">{o.severity}</span>}
                        {o.status && <span>{String(o.status).replace("_", " ")}</span>}
                        {typeof o.riskScore === "number" && <span title="Risk score">{o.riskScore}</span>}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              )}

              {dataActions.length > 0 && (
                <CommandGroup heading="Search your data">
                  {dataActions.map((action) => (
                    <CommandItem
                      key={action.key}
                      value={`action:${action.key}`}
                      onSelect={() => go(action.href)}
                      className="cursor-pointer"
                      data-testid={`global-search-action-${action.key}`}
                    >
                      <action.icon className="h-4 w-4 shrink-0 text-amber-500 dark:text-amber-400" />
                      <span className="truncate">{action.label}</span>
                      <span className="ml-auto shrink-0 text-[10px] text-gray-400 dark:text-slate-500">
                        {action.hint}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              )}
            </CommandList>

            <div className="flex items-center gap-4 border-t border-gray-200 dark:border-white/[0.07] px-3 py-2 text-[10px] text-gray-400 dark:text-slate-500">
              <span className="flex items-center gap-1">
                <CornerDownLeft className="h-3 w-3" /> open
              </span>
              <span>↑ ↓ navigate</span>
              <span>esc close</span>
              <span className="ml-auto hidden sm:inline">
                {isMac ? "⌘K" : "Ctrl+K"} or / from anywhere
              </span>
            </div>
          </Command>
        </DialogContent>
      </Dialog>
    </>
  );
}

export default GlobalSearch;
