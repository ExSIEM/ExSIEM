/**
 * The parsed fields of one event, on the row where the event is.
 *
 * WHY. Every field this renders was already on the page. server/logNormalizer.ts
 * extracts a full ECS document per event — process, parent process and command
 * line, file path and sha256, the DNS question, HTTP method and status, winlog
 * event_id and logon_type, cloud account, host OS, source geo, MITRE tactic and
 * technique — the search API returns it, and the browser threw it away. Four
 * fields were rendered; the rest were a scroll through the raw line by eye.
 *
 * Each value is a PIVOT: clicking `svc_backup` or `powershell.exe` narrows the
 * current search to it rather than asking an analyst to retype what is already
 * on screen. A field with no ExQL filter behind it renders as text instead of
 * as a button that would produce an "unknown field" error.
 *
 * It never implies it showed everything: when the field cap drops leaves, the
 * count says so, the same rule the facet panel's `partial` header follows.
 *
 * #StumpIndustriesLLC;)
 */
import { useMemo, useState } from "react";
import { Filter, Copy, Check } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { copyText } from "@/lib/copyText";
import { collectLogFields, pivotFragment, pivotFragmentFor, type LogLike, type LogField } from "@/lib/logFields";

/** Above this many fields a list is faster to filter than to scan. */
const FILTER_THRESHOLD = 12;

function FieldRow({
  field,
  onPivot,
}: {
  field: LogField;
  onPivot?: (fragment: string, label: string) => void;
}) {
  const [copied, setCopied] = useState(false);
  const fragment = pivotFragment(field);
  const clickable = Boolean(onPivot && fragment);
  // An array leaf (`related.ip: 1.1.1.1, 2.2.2.2`) offers one pivot PER
  // MEMBER: a pivot on the joined display text matched nothing, because the
  // engine compares against each member.
  const memberPivots = onPivot && field.members && field.members.length > 1
    ? field.members.map((m) => ({ member: m, fragment: pivotFragmentFor(field, m) })).filter((x): x is { member: string; fragment: string } => !!x.fragment)
    : [];

  return (
    <div className="flex items-baseline gap-2 min-w-0 group/field" data-testid={`logfield-${field.key}`}>
      <span
        className={cn(
          "shrink-0 text-xs w-40 truncate",
          field.origin === "column" ? "text-foreground/70 font-medium" : "text-muted-foreground",
        )}
        title={field.key}
      >
        {field.label}
      </span>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            disabled={!clickable}
            data-testid={`logfield-value-${field.key}`}
            aria-label={clickable ? `Narrow the search to ${field.label} ${field.value}` : `${field.label}: ${field.value}`}
            onClick={(e) => { e.stopPropagation(); if (clickable) onPivot!(fragment!, `${field.label}: ${field.value}`); }}
            className={cn(
              "min-w-0 flex-1 text-left font-mono text-xs break-all rounded px-1 -mx-1",
              clickable ? "hover:bg-muted cursor-pointer" : "cursor-default",
            )}
          >
            {clickable && <Filter className="inline h-2.5 w-2.5 mr-1 opacity-0 group-hover/field:opacity-60" />}
            {field.value}
            {field.truncated && <span className="ml-1 text-muted-foreground italic">(cut — full text is in the raw line)</span>}
          </button>
        </TooltipTrigger>
        <TooltipContent className="max-w-lg break-all">
          <span className="font-mono">{field.key}</span>
          {clickable ? <> — click to narrow: <span className="font-mono">{fragment}</span></>
            : memberPivots.length > 0 ? " — click a member to narrow to it"
            : " — no filter for this field"}
        </TooltipContent>
      </Tooltip>
      {memberPivots.length > 0 && (
        <span className="flex flex-wrap gap-1 shrink-0" data-testid={`logfield-members-${field.key}`}>
          {memberPivots.map(({ member, fragment: frag }) => (
            <button
              key={member}
              type="button"
              data-testid={`logfield-member-${field.key}`}
              aria-label={`Narrow the search to ${field.label} ${member}`}
              title={`Narrow: ${frag}`}
              onClick={(e) => { e.stopPropagation(); onPivot!(frag, `${field.label}: ${member}`); }}
              className="font-mono text-[10px] rounded border border-border px-1 hover:bg-muted"
            >
              <Filter className="inline h-2.5 w-2.5 mr-0.5 opacity-60" />
              {member}
            </button>
          ))}
        </span>
      )}
      <button
        type="button"
        aria-label={`Copy ${field.label}`}
        data-testid={`logfield-copy-${field.key}`}
        onClick={(e) => {
          e.stopPropagation();
          void copyText(field.value).then((done) => { if (done) { setCopied(true); setTimeout(() => setCopied(false), 1200); } });
        }}
        className="shrink-0 opacity-0 group-hover/field:opacity-100 transition-opacity text-muted-foreground hover:text-foreground"
      >
        {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      </button>
    </div>
  );
}

export function LogFieldTable({
  log,
  onPivot,
  className,
  columns = 2,
}: {
  log: LogLike | null | undefined;
  /** Called with an ExQL fragment like `process.name = "powershell.exe"`. */
  onPivot?: (fragment: string, label: string) => void;
  className?: string;
  columns?: 1 | 2;
}) {
  const { fields, omitted, omittedDeep = 0, omittedArrayItems = 0 } = useMemo(() => collectLogFields(log), [log]);
  const [needle, setNeedle] = useState("");

  if (fields.length === 0) return null;

  const n = needle.trim().toLowerCase();
  const shown = n
    ? fields.filter((f) => f.key.toLowerCase().includes(n) || f.label.toLowerCase().includes(n) || f.value.toLowerCase().includes(n))
    : fields;

  return (
    <div className={cn("space-y-1", className)} data-testid="log-field-table">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-xs font-medium text-muted-foreground" data-testid="text-field-count">
          {fields.length} parsed field{fields.length === 1 ? "" : "s"}
          {/* Never imply the list is complete when the cap cut it. */}
          {omitted > 0 && ` (${omitted} more not shown)`}
          {omittedDeep > 0 && ` (${omittedDeep} nested deeper than the table reads, not shown)`}
          {omittedArrayItems > 0 && ` (${omittedArrayItems} more list item${omittedArrayItems === 1 ? "" : "s"} not shown)`}
          {n && ` — ${shown.length} match "${needle.trim()}"`}
        </span>
        {fields.length > FILTER_THRESHOLD && (
          <Input
            value={needle}
            onChange={(e) => setNeedle(e.target.value)}
            onClick={(e) => e.stopPropagation()}
            placeholder="Filter fields…"
            aria-label="Filter the parsed fields of this event"
            data-testid="input-field-filter"
            className="h-6 w-44 text-xs"
          />
        )}
      </div>
      {shown.length === 0 ? (
        <p className="text-xs italic text-muted-foreground" data-testid="text-no-field-match">
          No field on this event matches “{needle.trim()}”.
        </p>
      ) : (
        <div className={cn("gap-x-6 gap-y-0.5", columns === 2 ? "grid md:grid-cols-2" : "space-y-0.5")}>
          {shown.map((f) => (
            <FieldRow key={f.key} field={f} onPivot={onPivot} />
          ))}
        </div>
      )}
    </div>
  );
}
