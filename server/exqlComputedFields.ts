// EXQL-005 (Manus AI UX audit, "ExSIEM Log Search Usability and Analyst-
// Experience Report"): validateExQL()'s static where-field check only knew a
// fixed schema catalog (ALLOWED_EXQL_FIELDS) — it had no notion of a field a
// pipe EARLIER IN THE SAME QUERY computes (eval/urldecode/join/rex/...). So a
// `where` clause on any such field was flagged "Unknown field ... matches
// nothing (fails closed)" even when the query ran correctly and the filter
// matched real rows: live verification of this report's own RG-17
// (`join ... | where join_severity = critical`) and RG-25
// (`urldecode ... as decoded_url | where decoded_url contains select`)
// returned the right rows while carrying that false warning. A warning that
// contradicts the results it rides on is worse than no warning — exactly the
// trust problem the report's executive summary describes, just inverted: here
// the result is right and the message says it can't be.
//
// Kept off exqlEngine.ts (module-size ratchet) — exqlEngine.ts's validateExQL
// imports and calls this directly.

interface MinimalPipe {
  type: string;
  args: Record<string, any>;
}

export interface PipelineComputedFields {
  names: Set<string>;
  anyJoinField: boolean;
  /** True if `field` is a name some pipe in the query could plausibly produce.
   * A `join` pipe with no explicit `keep` list enriches with every field the
   * right-side row has, under a `join_` prefix — unknowable statically, so any
   * `join_*`-prefixed field is accepted rather than flagged. */
  has(field: string): boolean;
}

/** Mirrors the pipe types the engine treats as field-producing when routing a
 * `where` clause to in-memory filtering (see the `computedWheres` build in
 * executeExQL) — used here to keep the static validator's notion of "known
 * field" in step with what the engine actually accepts. */
export function pipelineComputedFieldNames(pipes: MinimalPipe[]): PipelineComputedFields {
  const names = new Set<string>();
  let anyJoinField = false;
  let sawTransaction = false;
  for (const pipe of pipes) {
    const args = pipe.args || {};
    switch (pipe.type) {
      case "eval": case "bin": case "risk": case "delta": case "accum":
        if (args.name) names.add(args.name);
        if (args.as) names.add(args.as);
        break;
      case "rex": case "extract": {
        const jsPattern = String(args.pattern || "").replace(/\(\?P</g, "(?<");
        for (const m of jsPattern.matchAll(/\(\?<(\w+)>/g)) names.add(m[1]);
        if (args.as) names.add(args.as);
        break;
      }
      case "eventstats": case "streamstats": {
        if (args.as) names.add(args.as);
        if (args.fnAlias) names.add(args.fnAlias);
        const fnField = args.fnField;
        names.add(fnField ? `${args.fn || "count"}_${fnField}` : "count");
        break;
      }
      // An aggregation's OUTPUT columns. The executor routes a `where` on any
      // non-column field to in-memory evaluation after the in-memory stats, so
      // `stats count by sourceIp | where count > 50` runs exactly as written —
      // but the validator read `count` against the base columns and called it
      // unknown. 26 of the engine's own 352 syntax-help examples failed its
      // validation that way, and generateExQL refused every model answer of
      // that shape, so Ask AI could not express a threshold hunt (2026-10-09).
      // Names follow the executor: `count` for a bare count, `<fn>_<field>`
      // for a function over a field, an `as` alias when given.
      case "stats": {
        if (args.fnAlias) names.add(args.fnAlias);
        names.add(args.fnField ? `${args.fn || "count"}_${args.fnField}` : "count");
        break;
      }
      case "multistats":
        for (const f of Array.isArray(args.fns) ? args.fns : []) {
          if (f?.as) names.add(f.as);
          else if (f?.field) names.add(`${f.fn || "count"}_${f.field}`);
          else names.add(f?.fn || "count");
        }
        break;
      case "count": case "top": case "rare":
        names.add("count");
        break;
      case "timechart":
        names.add(args.field ? `${args.fn || "count"}_${args.field}` : "count");
        if (args.as) names.add(args.as);
        break;
      // ioclookup enriches every row with the IOC virtual fields; the executor
      // applies a `where` on them after the enrichment (IOC_VIRTUAL_FIELDS in
      // server/exqlEngine.ts — tests/exql-help-examples-validate.test.ts pins
      // that this list and that one agree).
      case "ioclookup":
        for (const f of ["ioc_match", "ioc_threat_level", "ioc_type", "ioc_confidence", "ioc_source"]) names.add(f);
        break;
      case "urldecode": case "base64decode": case "len": case "split":
      case "coalesce": case "concatv": case "replace":
        if (args.as) names.add(args.as);
        break;
      case "join":
        if (Array.isArray(args.keepFields) && args.keepFields.length > 0) {
          for (const f of args.keepFields) if (f !== args.onField) names.add(`join_${f}`);
        } else {
          anyJoinField = true;
        }
        break;
      case "transaction":
        sawTransaction = true;
        break;
    }
  }
  if (sawTransaction) {
    for (const f of ["_tx_count", "_tx_duration_ms", "_tx_duration_s", "_tx_start", "_tx_end"]) names.add(f);
  }
  return { names, anyJoinField, has: (field: string) => names.has(field) || (anyJoinField && field.startsWith("join_")) };
}
