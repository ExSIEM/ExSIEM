/**
 * One box that searches the whole case, not just its title.
 *
 * The queue's search matched the title, the description and the id. What an
 * analyst actually remembers is somewhere else — the comment where somebody
 * wrote "escalated to IR", the evidence record naming mimikatz, the filename of
 * the .eml that started it, the answer that came back from the asset owner, the
 * Jira key. A bare word now reaches all of them, and `field:value` narrows.
 *
 * THE HELP IS GENERATED FROM THE PARSER'S OWN VOCABULARY
 * (shared/caseQueryFields.ts). A search box whose help is written by hand
 * drifts from what the server accepts, and then the product is teaching people
 * syntax it rejects. Click a field in the help and it is inserted for you.
 *
 * WHEN THE SERVER REFUSES A QUERY IT SAYS WHY, HERE. A typo'd field (
 * `assigne:me`) is not quietly demoted to a phrase — that returns zero rows and
 * reads as "you have no cases", which is a lie about the estate rather than a
 * message about the query.
 *
 * #StumpIndustriesLLC;)
 */
import { useMemo, useRef, useState, forwardRef } from "react";
import { Search, HelpCircle, X } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import { CASE_QUERY_FIELDS, type CaseQueryField } from "@shared/caseQueryFields";

/** The four an analyst reaches for on most shifts, offered as one click each. */
const QUICK: ReadonlyArray<{ label: string; q: string; hint: string }> = [
  { label: "Mine, open", q: "is:mine is:active", hint: "Assigned to you and not settled" },
  { label: "Unassigned", q: "is:unassigned is:active", hint: "Nobody has picked these up" },
  { label: "Breaching", q: "due:<4h is:active", hint: "SLA deadline inside four hours" },
  { label: "High risk", q: "score>=75", hint: "Triage score in the critical band" },
];

function FieldHelp({ onInsert }: { onInsert: (token: string) => void }) {
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const shown = useMemo<CaseQueryField[]>(
    () => (needle
      ? CASE_QUERY_FIELDS.filter((f) =>
          f.name.includes(needle) ||
          (f.aliases ?? []).some((a) => a.includes(needle)) ||
          f.help.toLowerCase().includes(needle))
      : [...CASE_QUERY_FIELDS]),
    [needle],
  );

  return (
    <div className="space-y-2" data-testid="panel-case-search-help">
      <div>
        <p className="text-sm font-medium">Search the whole case</p>
        <p className="text-xs text-muted-foreground">
          A bare word matches the title, description, tags, every comment, every piece of evidence,
          attachment names, information requests and the linked ticket. Add <code>field:value</code> to narrow.
        </p>
      </div>
      <Input
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="Filter fields…"
        aria-label="Filter the searchable fields"
        className="h-7 text-xs"
        data-testid="input-field-help-filter"
      />
      <div className="max-h-72 overflow-y-auto pr-1 space-y-1">
        {shown.map((f) => (
          <button
            key={f.name}
            type="button"
            onClick={() => onInsert(f.example)}
            className="w-full text-left rounded px-1.5 py-1 hover:bg-muted"
            data-testid={`help-field-${f.name}`}
          >
            <div className="flex items-baseline gap-2">
              <code className="text-xs font-mono text-foreground">{f.name}</code>
              {f.aliases?.length ? (
                <span className="text-[10px] text-muted-foreground">also {f.aliases.join(", ")}</span>
              ) : null}
              <code className="ml-auto text-[10px] font-mono text-muted-foreground">{f.example}</code>
            </div>
            <p className="text-[11px] text-muted-foreground leading-snug">{f.help}</p>
          </button>
        ))}
        {shown.length === 0 && (
          <p className="text-xs italic text-muted-foreground px-1.5 py-2">No field matches “{filter.trim()}”.</p>
        )}
      </div>
      <div className="border-t pt-2 text-[11px] text-muted-foreground space-y-0.5">
        <p><code className="font-mono">-tag:test</code> excludes · <code className="font-mono">OR</code> joins alternatives · quotes keep a phrase together</p>
        <p><code className="font-mono">created:&lt;7d</code> is the last week · <code className="font-mono">created:&gt;30d</code> is older than a month</p>
      </div>
    </div>
  );
}

export const CaseSearchBar = forwardRef<HTMLInputElement, {
  value: string;
  onChange: (next: string) => void;
  /** Whatever the server said was wrong with the query, verbatim. */
  errors?: string[] | null;
  className?: string;
}>(function CaseSearchBar({ value, onChange, errors, className }, ref) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const insert = (fragment: string) => {
    const next = value.trim() ? `${value.trim()} ${fragment}` : fragment;
    onChange(next);
    inputRef.current?.focus();
  };

  return (
    <div className={cn("flex-1 min-w-0 space-y-1", className)}>
      <div className="flex gap-1">
        <div className="relative flex-1 min-w-0">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            ref={(el) => {
              inputRef.current = el;
              if (typeof ref === "function") ref(el);
              else if (ref) (ref as React.MutableRefObject<HTMLInputElement | null>).current = el;
            }}
            placeholder='Search everything — a word, or status:open assignee:me severity>=high   (press / )'
            className={cn("pl-8 pr-8", errors?.length && "border-red-500 focus-visible:ring-red-500")}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            aria-invalid={Boolean(errors?.length)}
            data-testid="input-case-search"
          />
          {value && (
            <button
              type="button"
              onClick={() => onChange("")}
              aria-label="Clear the search"
              className="absolute right-2 top-2.5 text-muted-foreground hover:text-foreground"
              data-testid="button-clear-case-search"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
        <Popover>
          <PopoverTrigger asChild>
            <Button variant="outline" size="icon" aria-label="What can I search for?" data-testid="button-case-search-help">
              <HelpCircle className="h-4 w-4" />
            </Button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-96">
            <FieldHelp onInsert={insert} />
          </PopoverContent>
        </Popover>
      </div>

      {errors?.length ? (
        <div className="text-xs text-red-600 dark:text-red-400 space-y-0.5" data-testid="text-case-search-error">
          {errors.slice(0, 4).map((e) => <p key={e}>{e}</p>)}
        </div>
      ) : (
        <div className="flex flex-wrap gap-1" data-testid="row-case-search-quick">
          {QUICK.map((q) => (
            <Badge
              key={q.label}
              variant="outline"
              title={q.hint}
              onClick={() => onChange(q.q)}
              className="cursor-pointer text-[10px] font-normal hover:bg-muted"
              data-testid={`quick-${q.label.replace(/[^a-z]+/gi, "-").toLowerCase()}`}
            >
              {q.label}
            </Badge>
          ))}
        </div>
      )}
    </div>
  );
});
