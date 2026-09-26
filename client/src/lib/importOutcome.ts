/**
 * The toast for a bulk CSV import's row outcome: nothing / some / all imported.
 *
 * POST /api/assets/bulk-import answers 200 with per-row results even when
 * every row failed; the Assets page used to toast "Import Successful" with the
 * route's message ("Successfully imported 0 asset(s)"). Pure so the gate can
 * drive every branch.
 *
 * #StumpIndustriesLLC;)
 */
export interface ImportResults { success?: number; failed?: number; errors?: string[] }

export function importOutcome(
  type: "assets" | "segments",
  results: ImportResults | undefined,
  fallback?: string,
): { title: string; description?: string; variant?: "destructive" } {
  if (!results) return { title: "Import completed", description: fallback || undefined };
  const errs = results.errors ?? [];
  // The import records one error line per failed row; `failed` is a courtesy count.
  const ok = Number(results.success ?? 0), bad = Number(results.failed ?? errs.length);
  const first = errs.slice(0, 3).join("; ");
  const more = errs.length > 3 ? ` (+${errs.length - 3} more)` : "";
  const rows = (n: number) => `${n} row${n === 1 ? "" : "s"}`;
  if (ok === 0 && bad > 0) return { title: "Nothing imported", description: `${rows(bad)} failed: ${first}${more}`, variant: "destructive" };
  if (ok === 0) return { title: "Nothing imported", description: "The file had no rows to import.", variant: "destructive" };
  if (bad > 0) return { title: `Imported ${ok} of ${ok + bad} ${type}`, description: `${rows(bad)} failed: ${first}${more}` };
  return { title: "Import Successful", description: `Imported ${ok} ${type === "assets" ? "asset" : "segment"}${ok === 1 ? "" : "s"}.` };
}
