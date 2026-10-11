/**
 * Grouping a log search by a name that cannot group is now SAID OUT LOUD.
 *
 * The engine already tells an analyst when a `where` field maps to no column
 * ("…so a positive filter matches nothing (fails closed)"). The grouping pipes
 * said nothing at all, and their failure is harder to spot because it looks
 * like an answer. Measured against 120 seeded rows:
 *
 *     | count by hostname      → one row, hostname: null, count: 120
 *     | top 3 domain           → one row, domain: null,   count: 120
 *     | count by country       → one row, country: null,  count: 120
 *     | dedup hostname         → ONE row returned, totalCount 1, out of 120
 *
 * `success: true`, no warning, no log line. `hostname`, `domain`, `country` and
 * `tenant` are not typos — `hostname` is in the engine's own `where` allowlist
 * and `where hostname = x` validates clean, because it executes as a text
 * shortcut across several columns. A shortcut has no single value per row, so
 * grouping by one cannot work, and the `dedup` case is worse than a useless
 * chart: 120 rows collapse to 1 and `totalCount` agrees.
 *
 * Two checks, because the two causes need different words:
 *
 *   • STATIC (validateExQL) — the key resolves to no column of a log row.
 *     Nothing about the data can change that, so it is said before execution,
 *     with the groupable field the analyst almost certainly meant.
 *   • RUNTIME (executeExQL) — the key resolves fine (`np.*`, a real column)
 *     but nothing in the matched set carries a value for it, so the one bucket
 *     is the whole result. Only the rows can show this.
 *
 * Pinned by tests/exql-grouping-key-is-reported.test.ts.
 */

/**
 * The eleven first-class sources that are NOT log rows. Every other source
 * name — `logs` itself and the ~150 virtual sources (`auth`, `firewall`, `dns`,
 * …) — reads security_logs, so the log-column check applies to it. Listed as
 * the exclusion rather than the inclusion for exactly that reason: a new
 * virtual source must not silently opt out of the check.
 */
export const NON_LOG_SOURCES: ReadonlySet<string> = new Set([
  "alerts", "offenses", "anomalies", "profiles", "iocs", "assets",
  "rules", "users", "playbooks", "agents", "tenants",
]);

/**
 * What an everyday name means when the name itself cannot group a log row.
 *
 * Each target was verified to resolve to a real column or `np.*` path by
 * executing `top 2 <target>` through the engine. This is also what
 * server/nlHeuristicTranslator.ts emits for the same words, so the plain-English
 * path and the warning here cannot disagree about what "top 10 hosts" means.
 */
export const LOG_GROUPABLE_ALTERNATE: Readonly<Record<string, string>> = {
  host: "host.name", hostname: "host.name", hostnames: "host.name",
  computer: "host.name", machine: "host.name", device: "host.name",
  server: "host.name", node: "host.name", box: "host.name",
  domain: "dns.question.name", domains: "dns.question.name",
  fqdn: "dns.question.name", fqdns: "dns.question.name",
  site: "url.domain", website: "url.domain",
  country: "source.geo.country_iso_code", geo: "source.geo.country_iso_code",
  location: "source.geo.country_iso_code", nation: "source.geo.country_iso_code",
  tenant: "tenantId", customer: "tenantId", org: "tenantId", organization: "tenantId",
};

/** A grouping key a parsed pipeline names, and the pipe that named it. */
export interface GroupKeyRef {
  /** How to name the pipe in a message: "count by", "top", "dedup", … */
  pipe: string;
  /** The field AS TYPED. */
  field: string;
  /**
   * True when the field is what a statistic is computed OVER rather than what
   * the rows are grouped BY. `stats distinct(hostname) by message` answers
   * `hosts: 0` against 120 rows — a statistic over a field no row carries is
   * not a mis-grouping, it is a zero presented as a measurement, so it gets
   * its own sentence.
   */
  statOf?: boolean;
}

/**
 * Every key a pipeline groups, dedups or buckets by, in pipeline order.
 *
 * `dedup` is in here deliberately. It is not an aggregation, but it keys rows
 * the same way and fails the same way — over a field no row carries, every row
 * has the same empty key and the query returns one of them.
 */
export function groupKeyRefs(pipes: ReadonlyArray<{ type: string; args: any }>): GroupKeyRef[] {
  const out: GroupKeyRef[] = [];
  const push = (pipe: string, field: unknown, statOf?: boolean) => {
    if (typeof field === "string" && field.trim()) out.push({ pipe, field: field.trim(), statOf });
  };
  for (const p of pipes) {
    const a = p.args ?? {};
    switch (p.type) {
      case "count":
        if (!a.totalOnly) push("count by", a.field);
        break;
      case "top": case "rare":
        push(p.type, a.rawField ?? a.field);
        break;
      case "stats": case "multistats": {
        const by: unknown[] = Array.isArray(a.rawByFields) ? a.rawByFields
          : Array.isArray(a.byFields) ? a.byFields : [];
        for (const f of by) push(`${p.type} … by`, f);
        // What the statistic reads. `stats` carries one; `multistats` one per fn.
        push(`${p.type} ${String(a.fn ?? "")}()`.replace("  ", " "), a.fnField, true);
        for (const fn of (Array.isArray(a.fns) ? a.fns : [])) {
          push(`${p.type} ${String(fn?.fn ?? "")}()`, fn?.field, true);
        }
        break;
      }
      case "timechart":
        push("timechart … by", a.byField);
        push(`timechart ${String(a.fn ?? "")}()`, a.fnField, true);
        break;
      case "dedup":
        push("dedup", a.field);
        break;
      case "eventstats": case "streamstats":
        push(`${p.type} … by`, a.byField);
        push(`${p.type} ${String(a.fn ?? "")}()`, a.fnField, true);
        break;
      case "transaction":
        // Groups rows into transactions by a key; over a field no row carries,
        // every matched row joins ONE transaction.
        push("transaction by", a.byField ?? a.rawField ?? a.field);
        break;
      default:
        break;
    }
  }
  return out;
}

export interface GroupKeyContext {
  /** The parsed source, so a non-log source skips the log-column check. */
  source: string;
  /** The engine's own field resolution (exqlEngine's normalizeField). */
  normalizeField: (field: string) => string;
  /** Names a log row actually carries one value of. */
  logColumns: ReadonlySet<string>;
  /** True for a `np.`/`rp.` JSONB path the engine groups by. */
  isJsonbPath: (normalized: string) => boolean;
  /** Fields an earlier pipe in this same query computes (eval/rex/bin/extract).
   *  A `has`-shaped object, not a Set: the engine's own answer is a predicate
   *  (a `join` with no keep-list can produce fields unknowable statically). */
  computed: { has(field: string): boolean };
  /** True when the name is accepted in a `where` filter, which changes the wording. */
  isWhereField: (field: string) => boolean;
  /** The engine's did-you-mean, for a name that is simply not known. */
  suggest: (field: string) => string | null | undefined;
}

export interface GroupKeyFinding {
  field: string;
  warning: string;
}

/**
 * The static half: group keys that cannot group on this source.
 *
 * Says what the analyst gets instead of a grouping, because "unknown field" on
 * its own does not predict a single unlabelled bucket holding every row.
 */
export function ungroupableKeyFindings(
  pipes: ReadonlyArray<{ type: string; args: any }>,
  ctx: GroupKeyContext,
): GroupKeyFinding[] {
  if (NON_LOG_SOURCES.has(ctx.source)) return [];
  const findings: GroupKeyFinding[] = [];
  const seen = new Set<string>();
  for (const { pipe, field, statOf } of groupKeyRefs(pipes)) {
    if (seen.has(field)) continue;
    const norm = ctx.normalizeField(field);
    if (ctx.computed.has(field) || ctx.computed.has(norm)) continue;
    if (ctx.logColumns.has(norm) || ctx.logColumns.has(field)) continue;
    if (ctx.isJsonbPath(norm) || ctx.isJsonbPath(field)) continue;
    seen.add(field);
    const alt = LOG_GROUPABLE_ALTERNATE[field.toLowerCase()];
    // A suggestion that repeats the field is not a suggestion. `closest` matches
    // the name itself whenever it is in the where-allowlist — which is exactly
    // the case this check is about — and "did you mean \"role\"?" for `count by
    // role` reads as a bug in the product.
    const raw = alt ? undefined : ctx.suggest(field);
    const sug = raw && raw.toLowerCase() !== field.toLowerCase() ? raw : undefined;
    const because = ctx.isWhereField(field)
      ? "it is accepted in a `where` filter — as a shortcut across several columns, or as a field of another source — but no log row carries it as a single column"
      : "it maps to no column of a log row";
    const consequence = statOf
      ? "so the statistic is computed over no values at all and reports 0 (or null) as if it were a measurement"
      : pipe === "dedup"
      ? "so every matched row has the same empty key and the query returns ONE row with a totalCount of 1"
      : pipe === "transaction by"
      ? "so every matched row joins a single transaction instead of being grouped into sessions"
      : "so every matched row falls into a single unlabelled bucket instead of being grouped";
    // The help clause ends the sentence when it is a question, so the message
    // never reads "…did you mean \"user\"?.".
    const help = alt ? `; group by "${alt}" instead.`
      : sug ? `; did you mean "${sug}"?` : ".";
    findings.push({
      field,
      warning: statOf
        ? `Cannot read "${field}" in ${pipe} — ${because}, ${consequence}${help}`
        : `Cannot ${pipe === "dedup" ? "dedup" : "group"} by "${field}" in ${pipe} — ${because}, ${consequence}${help}`,
    });
  }
  return findings;
}

/**
 * The runtime half: a grouping whose single bucket is keyed by nothing.
 *
 * The key resolved — `np.host.name`, `threatScore` — but no row in the matched
 * set carries a value, so the result is one bucket holding everything. That is
 * a real answer about the data (this field is not populated in these logs) and
 * it reads identically to a grouping, so it is stated rather than shown.
 *
 * The bucket's own `count` is the number of rows grouped. `totalCount` cannot
 * be used for it: the aggregation paths set `totalCount` to the number of
 * GROUPS, which is 1 in exactly the case being detected. That also bounds this
 * check honestly — it fires for the `count`/`top`/`rare` family, where the
 * count is in the row, and not for `stats avg(x) by <empty field>` or a
 * `dedup`, where nothing in the result says how many rows went in. The static
 * check above covers those whenever the field is the reason.
 */
export function emptyBucketWarning(
  rows: ReadonlyArray<Record<string, any>>,
  reportedFields: ReadonlySet<string>,
): string | null {
  if (rows.length !== 1) return null;
  const row = rows[0];
  const grouped = Number(row?.count);
  if (!Number.isFinite(grouped) || grouped <= 1) return null;
  const keys = Object.keys(row).filter((k) => k !== "count");
  if (keys.length !== 1) return null;
  const key = keys[0];
  const v = row[key];
  if (v !== null && v !== undefined && v !== "") return null;
  // Already named by the static check — one message per problem.
  if (reportedFields.has(key) || [...reportedFields].some((f) => key.endsWith(`.${f}`) || key === f)) return null;
  return `Grouped by "${key}", but no row in the matched set carries a value for it — ` +
    `the single bucket holds all ${grouped} matched rows rather than being a grouping. ` +
    `Either these logs do not populate that field, or a different field is the one you want.`;
}
