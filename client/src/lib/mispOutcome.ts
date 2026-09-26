/**
 * The toast for a MISP sync or attribute import, from what the route answered.
 *
 * Both routes answer 200 with per-batch results: `errors[]` records a batch
 * insert that failed (and, on sync, the chunks abandoned after it). The page
 * used to toast "MISP sync successful — Synced N IOCs" whenever `success` was
 * true and never looked at `errors`; the route now answers success only when
 * nothing failed, and this helper says what happened either way. Pure so the
 * gate can drive every branch (a MISP server is not exercisable here).
 *
 * #StumpIndustriesLLC;)
 */
export interface MispResult {
  success?: boolean;
  partial?: boolean;
  message?: string;
  syncedCount?: number;
  importedCount?: number;
  errors?: string[];
}

export function mispOutcome(verb: "sync" | "import", data: MispResult | null | undefined): { title: string; description?: string; variant?: "destructive" } {
  const n = Number(data?.syncedCount ?? data?.importedCount ?? 0);
  const errs = data?.errors ?? [];
  const first = errs.slice(0, 2).join("; ");
  const more = errs.length > 2 ? ` (+${errs.length - 2} more)` : "";
  const noun = verb === "sync" ? "Synced" : "Imported";
  if (!data || (data.success === false && !data.partial)) {
    return { title: verb === "sync" ? "MISP sync failed" : "MISP import failed", description: data?.message || first || "The server answered with an error.", variant: "destructive" };
  }
  if (errs.length > 0) {
    return { title: `${noun} ${n} IOCs — ${errs.length} batch error${errs.length === 1 ? "" : "s"}`, description: `${first}${more}. The remaining rows were not written; run it again after the cause is fixed.`, variant: "destructive" };
  }
  if (n === 0) return { title: verb === "sync" ? "MISP sync: nothing new" : "Nothing imported", description: data.message || "No new IOCs." };
  return { title: verb === "sync" ? "MISP sync successful" : "Import successful", description: data.message || `${noun} ${n} IOCs from MISP` };
}
