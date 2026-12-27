/**
 * The retained documents of an archived event, loaded when asked for.
 *
 * An archive search does not read the payload columns unless the query names
 * one, so an ordinary historical result arrives without them. This row used to
 * read "No raw payload retained" — about events whose raw line was in the
 * archive file (ExSIEM-ANALYST-004). It says "not loaded" now, and one click
 * fetches the documents for this event alone (server/lib/logEvidence.ts).
 *
 * Four answers, never merged: retained, not retained, not found, unavailable.
 */
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { apiJson } from "@/lib/queryClient";
import { retainedPayload } from "@/lib/retainedPayload";

type Evidence =
  | { state: "retained"; tier: string; rawPayload: unknown; normalizedPayload: unknown }
  | { state: "not_retained"; tier: string }
  | { state: "not_found" }
  | { state: "unavailable"; reason: string };

export function evidenceUrl(id: string, timestamp: string | Date): string {
  const at = timestamp instanceof Date ? timestamp.toISOString() : String(timestamp);
  return `/api/logs/evidence/${encodeURIComponent(id)}?at=${encodeURIComponent(at)}`;
}

export function ArchivedEvidence({ id, timestamp }: { id: string; timestamp: string | Date; tier?: string }) {
  const [answer, setAnswer] = useState<Evidence | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setBusy(true); setError(null);
    try { setAnswer(await apiJson<Evidence>(evidenceUrl(id, timestamp))); }
    catch (e: any) { setError(e?.message ? String(e.message) : "The request failed."); }
    finally { setBusy(false); }
  };

  if (!answer) return (
    <div className="text-xs text-muted-foreground flex flex-wrap items-center gap-2" data-testid={`text-evidence-not-loaded-${id}`}>
      <span>
        Retained documents not loaded — this event is in the archive, and a search does not read its payload unless asked.
        {error ? <span className="text-destructive"> Could not load: {error}</span> : null}
      </span>
      <Button type="button" variant="outline" size="sm" className="h-6 px-2 text-xs" disabled={busy} onClick={() => { void load(); }} data-testid={`button-load-evidence-${id}`}>
        {busy ? "Loading…" : error ? "Try again" : "Load retained evidence"}
      </Button>
    </div>
  );

  if (answer.state === "not_found") return (
    <p className="text-xs italic text-muted-foreground" data-testid={`text-evidence-not-found-${id}`}>
      This event was not found in the archive at its timestamp. That is not the same as nothing having been retained.
    </p>
  );
  if (answer.state === "unavailable") return (
    <p className="text-xs italic text-muted-foreground" data-testid={`text-evidence-unavailable-${id}`}>
      The retained documents could not be read: {answer.reason}. Whether a payload was retained is not known.
    </p>
  );
  if (answer.state === "not_retained") return (
    <p className="text-xs italic text-muted-foreground" data-testid={`text-no-raw-${id}`}>
      No raw payload retained for this event — the line above is the parser's summary, not evidence.
    </p>
  );

  const from = answer.tier === "cold" || answer.tier === "frozen" ? `the ${answer.tier} archive` : "the archive";
  const raw = retainedPayload(answer.rawPayload);
  const normalized = answer.normalizedPayload == null ? null : JSON.stringify(answer.normalizedPayload, null, 2);
  const pre = "mt-1 text-xs font-mono bg-sidebar text-sidebar-foreground p-2 rounded whitespace-pre-wrap break-all max-h-72 overflow-auto";
  return (
    <div className="space-y-1" data-testid={`evidence-${id}`}>
      {raw.kind === "line" ? (
        <details open>
          <summary className="cursor-pointer text-xs text-muted-foreground select-none">Raw log line ({raw.text.length} chars) — the verbatim event, read from {from}</summary>
          <pre className={pre} data-testid={`text-raw-${id}`}>{raw.text}</pre>
        </details>
      ) : raw.kind === "structured" ? (
        <details open>
          <summary className="cursor-pointer text-xs text-muted-foreground select-none">Retained input ({raw.fields} {raw.fields === 1 ? "field" : "fields"}) — read from {from}; there is no verbatim line for it</summary>
          <pre className={pre} data-testid={`text-structured-${id}`}>{raw.json}</pre>
        </details>
      ) : null}
      {normalized ? (
        <details>
          <summary className="cursor-pointer text-xs text-muted-foreground select-none">Normalized document — the fields ExSIEM read from it</summary>
          <pre className={pre} data-testid={`text-normalized-${id}`}>{normalized}</pre>
        </details>
      ) : null}
    </div>
  );
}
