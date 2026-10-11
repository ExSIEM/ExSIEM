/** ExSIEM — release regression test. */
/**
 * Grouping a log search by a name that cannot group is REPORTED.
 *
 * WHAT WAS WRONG. The engine already tells an analyst when a `where` field maps
 * to no column ("…so a positive filter matches nothing (fails closed)"). The
 * grouping pipes said nothing, and their failure looks like an answer. Measured
 * against the 120 rows this file seeds:
 *
 *     | count by hostname   one row, hostname: null, count: 120, success: true
 *     | top 3 domain        one row, domain: null,   count: 120, success: true
 *     | count by country    one row, country: null,  count: 120, success: true
 *     | dedup hostname      ONE row returned, totalCount 1, out of 120
 *
 * None of the four is a typo. `hostname` is in the engine's own `where`
 * allowlist and `where hostname = x` validates clean, because it executes as a
 * text shortcut across several columns — and a shortcut has no single value per
 * row. The plain-English translator emitted all four as group keys, so the
 * product's own NL path produced them (server/nlHeuristicTranslator.ts).
 *
 * A SECOND defect was found while fixing it: executeExQL did
 * `res.warnings = v.warnings`, ASSIGNING the validation warnings over whatever
 * the engine had already reported. A 90-day `| boguscmd 1 | count by level`
 * returned one warning (the unknown command) and dropped the partial-tier
 * notice that says the counts undercount older data — the exact warning
 * tests/exql-aggregation-coverage.test.ts exists to protect, lost to any query
 * that also had a typo.
 *
 * WHAT THIS PINS:
 *   • the four-plus-one ungroupable keys are each named, with the groupable
 *     field to use instead, and the consequence stated;
 *   • every field the engine CAN group by is not flagged — the check is only
 *     worth having if it never calls a working grouping broken (`severity` is
 *     derived from `level` onto every row and was flagged by the first draft);
 *   • each alternate the warning recommends actually groups;
 *   • a non-log source is exempt, and a virtual source is not;
 *   • warnings MERGE rather than replace.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-grouping-key-is-reported.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the ExQL grouping-key reporting exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-groupkey-${randomUUID().slice(0, 8)}`;
const TOTAL = 120;

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "exql group-key probe", `${TENANT}@example.test`]);
  const users = ["jdoe", "svc_backup", "admin", "mrossi"];
  const ips = ["10.0.0.5", "10.0.0.6", "203.0.113.9", "198.51.100.7"];
  const now = Date.now();
  for (let i = 0; i < TOTAL; i++) {
    const warn = i % 3 === 0;
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
         source_ip, destination_ip, port, protocol, action, "user")
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [`${TENANT}-${i}`, TENANT, new Date(now - i * 60_000).toISOString(), "sshd",
       warn ? "warn" : "info", "authentication",
       `${warn ? "Failed" : "Accepted"} password for ${users[i % 4]} from ${ips[i % 4]} port 4242 ssh2`,
       ips[i % 4], "10.0.0.1", 22, "tcp", warn ? "fail" : "allow", users[i % 4]],
    );
  }
}

/** The grouping warning for a field, if the engine reported one. */
const groupingWarning = (warnings: string[], field: string): string | undefined =>
  warnings.find((w) => /^Cannot (?:group|dedup) by /.test(w) && w.includes(`"${field}"`));

async function main(): Promise<void> {
  const { executeExQL, validateExQL } = await import("../server/exqlEngine");
  const { LOG_GROUPABLE_FIELDS } = await import("../server/exqlLogColumns");
  const { LOG_GROUPABLE_ALTERNATE, NON_LOG_SOURCES } = await import("../server/exqlGroupKeyWarnings");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 0. the corpus ===");
    {
      const all = await run("last 7d | count");
      ok(Number(all.rows?.[0]?.count) === TOTAL, `${TOTAL} rows in the window  [${all.rows?.[0]?.count}]`);
    }

    console.log("\n=== 1. the keys that cannot group are named, with what to use instead ===");
    for (const [field, alt] of [["hostname", "host.name"], ["domain", "dns.question.name"],
                                ["country", "source.geo.country_iso_code"], ["tenant", "tenantId"]] as const) {
      const r = await run(`last 7d | count by ${field}`);
      const rows = r.rows ?? [];
      const w = groupingWarning(r.warnings ?? [], field);
      ok(rows.length === 1 && rows[0][field] === null,
        `count by ${field} is still one unlabelled bucket — the shape is honest  [${JSON.stringify(rows[0])}]`);
      ok(w, `…and it is REPORTED, not silent  [${(r.warnings ?? []).length} warning(s)]`);
      ok(w?.includes(alt), `…naming "${alt}" as the field to group by instead  [${w?.slice(0, 120)}]`);
      ok(w?.includes("single unlabelled bucket"),
        `…and saying what the analyst got instead of a grouping  [${w?.slice(0, 160)}]`);
    }

    console.log("\n=== 2. the same for top/rare/stats/timechart, not just count by ===");
    for (const q of ["last 7d | top 3 hostname", "last 7d | rare 3 hostname",
                     "last 7d | stats count by hostname", "last 7d | timechart span=1h count by hostname"]) {
      const r = await run(q);
      ok(groupingWarning(r.warnings ?? [], "hostname"), `${q} reports it  [${JSON.stringify((r.warnings ?? []).slice(0, 1))}]`);
    }
    {
      // timechart is the one that does not silently mis-group: it reaches SQL and
      // dies with `column "hostname" does not exist`. The warning has to ride a
      // FAILED result too, or that raw Postgres message is all the analyst gets.
      const r = await run("last 7d | timechart span=1h count by hostname");
      ok(r.success === false, `timechart by an ungroupable key fails outright  [success=${r.success}]`);
      ok(groupingWarning(r.warnings ?? [], "hostname")?.includes("host.name"),
        `…and the failed result still carries what to use instead  [${JSON.stringify(r.warnings)?.slice(0, 120)}]`);
    }

    console.log("\n=== 2b. a STATISTIC over such a field reports 0 as if it were a measurement ===");
    {
      // `stats distinct(hostname) by message` answered `hosts: 0` against 120
      // rows in two shipped Explorer templates. A zero presented as a
      // measurement is not a mis-grouping, so it gets its own sentence.
      const r = await run("last 7d | stats count as events, distinct(hostname) as hosts by category");
      const w = (r.warnings ?? []).find((x: string) => x.startsWith('Cannot read "hostname"'));
      ok(Number(r.rows?.[0]?.hosts) === 0, `distinct(hostname) still answers 0  [${JSON.stringify(r.rows?.[0])}]`);
      ok(w?.includes("computed over no values at all"), `…and it is reported as such  [${w?.slice(0, 150)}]`);
      ok(w?.includes("host.name"), `…with the field that does carry a host  [${w?.slice(-60)}]`);
      const ev = await run("last 7d | eventstats avg(loginAttempts) as avg_attempts");
      ok((ev.warnings ?? []).some((x: string) => x.startsWith('Cannot read "loginAttempts"')),
        `an eventstats over a users-table column is reported too  [${JSON.stringify((ev.warnings ?? []).slice(0, 1))?.slice(0, 90)}]`);
      const tx = await run("last 7d | transaction by hostname maxspan=10m");
      ok((tx.warnings ?? []).some((x: string) => x.includes("single transaction")),
        `…and a transaction key that groups nothing says so  [${JSON.stringify((tx.warnings ?? []).slice(0, 1))?.slice(0, 90)}]`);
      // And the dotted field the warning recommends has to SURVIVE the parser.
      // `transaction`'s key was captured with `\w+`, which stops at the dot, so
      // `transaction by host.name` silently became `transaction by host` → the
      // `hostname` text shortcut → one transaction holding everything. The
      // engine's own recommended host field is dotted, so this was not an edge.
      const { parseExQLQuery } = await import("../server/exqlEngine");
      const txKey = (parseExQLQuery("last 7d | transaction by host.name maxspan=10m").pipes
        .find((x: any) => x.type === "transaction")?.args as any)?.byField;
      ok(txKey === "np.host.name", `transaction by host.name keeps the whole field  [${txKey}]`);
      const txClean = await run("last 7d | transaction by host.name maxspan=10m");
      ok(!(txClean.warnings ?? []).some((x: string) => /^Cannot /.test(x)),
        `…and is not reported as ungroupable  [${JSON.stringify(txClean.warnings)}]`);
    }

    console.log("\n=== 3. dedup over such a field loses 119 of 120 rows, and says so ===");
    {
      const r = await run("last 7d | dedup hostname");
      const w = groupingWarning(r.warnings ?? [], "hostname");
      ok((r.rows ?? []).length === 1, `dedup hostname returns one row of ${TOTAL}  [${(r.rows ?? []).length}]`);
      ok(w?.includes("returns ONE row"), `…and the warning says that, not "grouping"  [${w?.slice(0, 170)}]`);
    }

    console.log("\n=== 4. an unknown key gets the plain message and no invented alternate ===");
    {
      const r = await run("last 7d | count by frobnicate");
      const w = groupingWarning(r.warnings ?? [], "frobnicate");
      ok(w?.includes("maps to no column of a log row"), `count by frobnicate is reported  [${w?.slice(0, 110)}]`);
      ok(!/did you mean "frobnicate"/.test(w ?? ""), `…and is not told it meant "frobnicate"  [${w?.slice(0, 160)}]`);
      // `role` is a users-source column, so it IS in the where-allowlist and the
      // engine's did-you-mean matches it to itself. "Cannot group by \"role\" …
      // did you mean \"role\"?" reads as a bug in the product, so the suggestion
      // is dropped when it only repeats the field.
      const r2 = await run("last 7d | count by role");
      const w2 = groupingWarning(r2.warnings ?? [], "role");
      ok(w2, `count by role on log rows is reported  [${w2?.slice(0, 90)}]`);
      ok(!/did you mean "role"/i.test(w2 ?? ""),
        `…and is not told it meant "role"  [${w2?.slice(-70)}]`);
    }

    console.log("\n=== 5. NOT flagged: every field the engine can actually group by ===");
    {
      const wrongly: string[] = [];
      for (const f of LOG_GROUPABLE_FIELDS) {
        const v = validateExQL(`last 7d | count by ${f}`);
        if (groupingWarning(v.warnings, f)) wrongly.push(f);
      }
      ok(wrongly.length === 0,
        `none of the ${LOG_GROUPABLE_FIELDS.size} groupable log fields is called ungroupable  [${wrongly.join(", ") || "none"}]`);
      // `severity` is the one the first draft got wrong: it is derived from
      // `level` onto every row, not a column, and `count by severity` works.
      const sev = await run("last 7d | count by severity");
      ok((sev.rows ?? []).length >= 2 && !groupingWarning(sev.warnings ?? [], "severity"),
        `count by severity groups and is not flagged  [${JSON.stringify((sev.rows ?? []).slice(0, 3))}]`);
      for (const q of ["last 7d | count by level", "last 7d | eval lvl = level | count by lvl",
                       'last 7d | rex field=message "for (?<who>[a-z_]+) from" | top 2 who']) {
        const r = await run(q);
        const bad = (r.warnings ?? []).filter((w: string) => /^Cannot (?:group|dedup) by /.test(w));
        ok(bad.length === 0, `${q} is not flagged  [${JSON.stringify(bad)}]`);
      }
    }

    console.log("\n=== 6. every alternate the warning recommends does group ===");
    {
      const bad: string[] = [];
      for (const alt of new Set(Object.values(LOG_GROUPABLE_ALTERNATE))) {
        const v = validateExQL(`last 7d | count by ${alt}`);
        if (v.warnings.some((w) => /^Cannot (?:group|dedup) by /.test(w))) bad.push(alt);
      }
      ok(bad.length === 0, `each recommended field is itself groupable  [${bad.join(", ") || "all good"}]`);
    }

    console.log("\n=== 7. a first-class non-log source is exempt; a virtual source is not ===");
    {
      for (const [q, field] of [["rules | count by severity", "severity"], ["users | count by role", "role"],
                                ["alerts | count by title", "title"], ["offenses | count by assignedTo", "assignedTo"],
                                ["iocs | count by threatLevel", "threatLevel"]] as const) {
        const v = validateExQL(q);
        ok(!groupingWarning(v.warnings, field), `${q} is not flagged  [${JSON.stringify(v.warnings)}]`);
      }
      const v = validateExQL("firewall last 7d | count by hostname");
      ok(groupingWarning(v.warnings, "hostname"),
        `a VIRTUAL source reads log rows, so it IS checked  [${JSON.stringify(v.warnings).slice(0, 110)}]`);
      ok(NON_LOG_SOURCES.size === 11, `the eleven non-log first-class sources are enumerated  [${NON_LOG_SOURCES.size}]`);
    }

    console.log("\n=== 8. a resolved field that no row carries is reported too ===");
    {
      const r = await run("last 7d | count by host.name");
      const w = (r.warnings ?? []).find((x: string) => x.startsWith("Grouped by "));
      ok((r.rows ?? []).length === 1, `count by host.name is one bucket on logs with no ExNorm host  [${(r.rows ?? []).length}]`);
      ok(w?.includes(`all ${TOTAL} matched rows`),
        `…and the warning counts the rows in it, which totalCount cannot  [${w?.slice(0, 150)}]`);
      // Not said twice: the static check already names a field it rejects.
      const r2 = await run("last 7d | count by hostname");
      ok(!(r2.warnings ?? []).some((x: string) => x.startsWith("Grouped by ")),
        `a key the static check named is not also reported by the runtime check  [${JSON.stringify(r2.warnings)}]`);
    }

    console.log("\n=== 9. warnings MERGE — a validation warning does not delete the engine's ===");
    {
      const r = await run("last 90d | boguscmd 1 | count by level");
      const w: string[] = r.warnings ?? [];
      ok(w.some((x) => x.includes("Unknown command")), `the unknown command is reported  [${w.length} warning(s)]`);
      ok(w.some((x) => x.includes("hot/warm tier")),
        `…and the partial-tier undercount notice SURVIVES it  [${JSON.stringify(w.map((x) => x.slice(0, 40)))}]`);
      ok(new Set(w).size === w.length, `…with no duplicates  [${w.length}]`);
    }

    console.log("\n=== 10. the shipped Explorer templates are themselves clean ===");
    {
      // Ground truth, not a copy of it: the catalog the ExQL Explorer's template
      // picker serves. THIRTY-EIGHT of its 352 queries grouped by `hostname`
      // (and one by `status`, one coalescing it, four taking percentiles of the
      // users table's `loginAttempts`), so the product handed analysts queries
      // that could not group — which is how all of this was found.
      const { EXQL_SYNTAX_HELP } = await import("../server/exqlSyntaxHelp");
      const examples: any[] = (EXQL_SYNTAX_HELP as any).examples ?? [];
      ok(examples.length > 300, `the catalog is the real one  [${examples.length} examples]`);
      const bad: string[] = [];
      for (const e of examples) {
        const q = typeof e === "string" ? e : (e?.query ?? "");
        if (!q) continue;
        const w = validateExQL(q).warnings.filter((x) => /^Cannot (?:group|dedup|read) /.test(x));
        if (w.length) bad.push(`${q.slice(0, 70)} → ${w[0].slice(0, 60)}`);
      }
      ok(bad.length === 0,
        `no shipped example groups by, dedups by or reads a field the source cannot provide  [${bad.length}${bad.length ? ": " + bad[0] : ""}]`);
    }

    console.log("\n=== 11. a REFUSED query carries the warnings out of the route too ===");
    {
      // The engine now attaches the static warnings to a failed result, but the
      // search route turns a failure into a thrown ExQLExecutionFailure and
      // answers 400 from its fields alone — so the warnings had to be added to
      // that carrier or they stopped at the engine boundary. Pinned on the route
      // SOURCE (comments stripped) rather than over HTTP, so it holds wherever
      // the handler lives (tests/_route-source.ts).
      const { readRouteSource } = await import("./_route-source");
      const { stripComments } = await import("./_strip-comments");
      const src = stripComments(readRouteSource());
      ok(/readonly supportedFields\?: string\[\], readonly warnings\?: string\[\],/.test(src),
        "the refusal carrier has a warnings field");
      ok(/result\.supportedFields, result\.warnings,/.test(src),
        "…the throw site fills it from the engine's result");
      ok(/error\.warnings\?\.length \? \{ warnings: error\.warnings \}/.test(src),
        "…and the 400 body includes it");
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== exql-grouping-key-is-reported: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
