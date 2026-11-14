/**
 * Start a rule from a log you have.
 *
 * The condition editor asked its author to know the field names up front. In
 * practice a rule starts from an event: someone has the line in front of them
 * and wants "more of these". Paste it here and the server parses it exactly as
 * ingest would (the same route the rule tester uses), then every value it
 * extracted is a button — click one and it becomes a condition.
 */
import { useEffect, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Loader2, Plus, ScanSearch } from "lucide-react";
import { apiJson } from "@/lib/queryClient";

export interface StarterCondition { field: string; operator: string; value: string }

interface ParsedLine {
  parserUsed: string | null;
  columns: Record<string, unknown>;
  normalized: Record<string, string>;
}

/** The dummy rule the parse rides on: it only has to compile. */
const PROBE_RULE = {
  id: null, name: "sample", severity: "low", timeWindowMinutes: 5,
  conditions: [{ field: "message", operator: "exists", value: "" }],
  ruleLogic: { conditions: [{ field: "message", operator: "exists", value: "" }], threshold: 1 },
};

/** Values that make poor conditions as they stand: ids and clocks that differ on every event. */
const VOLATILE = /(^|\.)(id|uuid|created|ingested|start|end|sequence|record_id|original|hash|kind)$|timestamp|^@/i;

export function conditionFor(field: string, value: unknown): StarterCondition {
  const v = String(value ?? "");
  // The message is prose: matching all of it would match only this one event.
  if (field === "message") return { field, operator: "contains", value: v.length > 80 ? v.slice(0, 80) : v };
  return { field, operator: "equals", value: v };
}

export function RuleSampleStarter({ onAdd, initialLine = "" }: { onAdd: (c: StarterCondition) => void; initialLine?: string }) {
  const [line, setLine] = useState(initialLine);
  const [parsed, setParsed] = useState<ParsedLine | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [added, setAdded] = useState<string[]>([]);

  const read = useMutation({
    mutationFn: async () => apiJson<any>("/api/siem/correlation-rules/test", "POST", {
      rule: PROBE_RULE,
      lines: [line.split("\n").map((l) => l.trim()).filter(Boolean)[0] ?? ""],
    }),
    onSuccess: (data) => {
      const p = data?.results?.[0]?.parsed ?? null;
      setParsed(p);
      setAdded([]);
      setError(p ? null : "Nothing could be read from that line.");
    },
    onError: (e: any) => { setParsed(null); setError(e?.message || "The line could not be read."); },
  });

  // Handed a line (from "Create a rule from this event"): read it straight away.
  useEffect(() => {
    if (initialLine.trim()) read.mutate();
    // Once, on mount: the line is fixed for this instance (the parent re-keys it).
  }, []);

  const chips: Array<{ field: string; value: string }> = [];
  if (parsed) {
    for (const [k, v] of Object.entries(parsed.columns ?? {})) {
      if (v === null || v === undefined || v === "") continue;
      chips.push({ field: k, value: String(v) });
    }
    const have = new Set(chips.map((c) => c.value));
    for (const [k, v] of Object.entries(parsed.normalized ?? {})) {
      if (v === null || v === undefined || v === "" || VOLATILE.test(k)) continue;
      const s = String(v);
      if (s.length > 120 || have.has(s)) continue; // already offered under its column name
      chips.push({ field: k, value: s });
    }
  }

  return (
    <div className="rounded-lg border p-3 space-y-2 bg-muted/30" data-testid="panel-rule-sample-starter">
      <p className="text-sm font-medium flex items-center gap-1.5"><ScanSearch className="h-4 w-4" /> Start from a log line</p>
      <p className="text-xs text-muted-foreground">
        Paste one raw log line. ExSIEM reads it the way ingest does and shows what it extracted — click a value to add it as a condition.
      </p>
      <Textarea
        rows={2}
        value={line}
        onChange={(e) => { setLine(e.target.value); setParsed(null); setError(null); }}
        placeholder="Paste a raw log line here"
        className="font-mono text-xs"
        data-testid="textarea-rule-sample"
      />
      <Button type="button" size="sm" variant="secondary" onClick={() => read.mutate()} disabled={read.isPending || !line.trim()} data-testid="button-read-sample">
        {read.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Reading…</> : "Read this log"}
      </Button>
      {error && <p className="text-xs text-red-500" data-testid="text-rule-sample-error">{error}</p>}
      {parsed && (
        <div className="space-y-1.5">
          <p className="text-xs text-muted-foreground">
            {parsed.parserUsed ? <>Read by <span className="font-mono">{parsed.parserUsed}</span>. </> : null}
            Click a value to require it:
          </p>
          <div className="flex flex-wrap gap-1.5" data-testid="list-rule-sample-fields">
            {chips.map(({ field, value }) => {
              const key = `${field}\u0000${value}`;
              const done = added.includes(key);
              return (
                <button
                  key={key}
                  type="button"
                  disabled={done}
                  onClick={() => { onAdd(conditionFor(field, value)); setAdded((a) => [...a, key]); }}
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-mono ${done ? "opacity-50" : "hover:bg-accent"}`}
                  title={done ? "Added" : `Add condition: ${field} ${field === "message" ? "contains" : "equals"} this value`}
                  data-testid={`chip-sample-${field}`}
                >
                  {!done && <Plus className="h-3 w-3" />}
                  <span className="text-muted-foreground">{field}:</span>
                  <span className="max-w-[22rem] truncate">{value}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
