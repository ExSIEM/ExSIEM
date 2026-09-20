/**
 * No declared index may be a strict left-prefix of another on the same table.
 *
 * The external audit of 2.1313.0 (L-03) ran a live index audit and found six
 * prefix-redundant groups. Every one of them was a declaration in
 * shared/schema.ts, so every fresh install had built them:
 *
 *   security_audit_events  idx_security_events_created  (created_at)
 *                            ⊂ idx_security_events_created_id  (created_at, id)
 *                          idx_security_events_tenant   (tenant_id)
 *                            ⊂ idx_security_events_tenant_created  (tenant_id, created_at, id)
 *   user_tenant_grants     idx_user_tenant_grants_user  (user_id)
 *                            ⊂ uq_user_tenant_grant  (user_id, tenant_id)
 *   agent_identities       idx_agent_identities_tenant  (tenant_id)
 *                            ⊂ idx_agent_identities_status / _type / _instance_uniq  (tenant_id, …)
 *
 * A btree whose columns are the leading columns of a wider btree on the same
 * table, with the same predicate, answers no query the wider one cannot: the
 * planner walks the wider index's leading columns exactly as it would walk the
 * narrow one. What the narrow one does do is cost a write on every INSERT and
 * UPDATE of the table — security_audit_events records every administrative
 * action — and hold disk it never earns back.
 *
 * tools/pg-index-audit.mjs finds the same thing on a LIVE database, from
 * pg_index. That is the right place to catch drift between the two places that
 * create indexes, and the wrong place to catch a declaration: it needs a
 * migrated Postgres, so it is skipped in exactly the lane where a new
 * `index(...)` lands. This gate reads the declarations through drizzle's own
 * getTableConfig — the objects drizzle-kit push turns into DDL — so a declared
 * redundancy fails before it reaches any database.
 *
 * Same rules as the live tool's PREFIX detector: same table, same access
 * method, same predicate (a partial index serves a different row set), strict
 * prefix by column name AND direction, and a UNIQUE or PRIMARY index is never
 * the redundant one (it carries a constraint). An exact duplicate is reported
 * too. Anything kept on purpose is named in KEPT_BY_DESIGN with its reason, as
 * the live tool does, and a stale entry there fails as loudly as a finding.
 *
 * The second half ties a removal to the upgrade path: an index dropped by a
 * migration must not still be declared here (push would build it again on the
 * next schema change, and tools/db-push.cjs would restore it on every upgrade),
 * and the four above must be dropped by a migration, or only NEW installs
 * would be clean.
 *
 * Run: npx tsx tests/schema-index-prefix-redundancy.test.ts    (no database)
 */
import { readdirSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { getTableConfig, index, pgTable, PgDialect, PgTable, uniqueIndex, varchar } from "drizzle-orm/pg-core";
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const dialect = new PgDialect();

/**
 * Prefix-redundant indexes kept on purpose. Each entry is a judgement, so each
 * carries its reason — and each must still describe a real redundancy, or it
 * is a stale exemption waiting to hide the next finding.
 */
const KEPT_BY_DESIGN = new Map<string, string>([
  // Mirrors tools/pg-index-audit.mjs: a two-column index is far smaller than
  // the five-column key it prefixes, and dashboards scan tenant+bucket ranges.
  ["idx_log_rollup_hourly_tenant_bucket", "smaller than the 5-column key it prefixes; dashboards scan tenant+bucket ranges"],
  ["idx_log_rollup_distinct_hourly_tenant_bucket", "same as log_rollup_hourly"],
]);

/**
 * Redundancies this gate found that a change did not remove. They are
 * findings, not exemptions: each names the follow-up that closes it, and the
 * entry fails as stale once that lands, so it cannot outlive the defect.
 *
 * Empty since idx_users_email went: a plain index duplicating the
 * users_email_unique constraint, outside the audit's six groups, and invisible
 * to the live tool's duplicate detector until that stopped grouping by
 * uniqueness. Removed from shared/schema.ts and server/dbOptimize.ts and
 * dropped by migrations/0035; the by-name check below keeps it gone.
 */
const DEFERRED = new Map<string, string>([]);

/** One index as the comparison sees it. `cols` is null for an expression index. */
interface Ix { name: string; unique: boolean; primary: boolean; method: string; pred: string; cols: string[] | null }
interface Finding { table: string; redundant: string; coveredBy: string; kind: "prefix" | "duplicate" }

/** "<column> <direction>", plus nulls/opclass only when they depart from the default. */
function colKey(name: string, cfg?: { order?: string; nulls?: string; opClass?: string }): string {
  const order = cfg?.order ?? "asc";
  const defaultNulls = order === "desc" ? "first" : "last";
  let k = `${name} ${order}`;
  if (cfg?.nulls && cfg.nulls !== defaultNulls) k += ` nulls ${cfg.nulls}`;
  if (cfg?.opClass) k += ` ${cfg.opClass}`;
  return k;
}

/** Every btree-shaped access path drizzle would create for a table. */
function describe(table: PgTable): { table: string; indexes: Ix[] } {
  const cfg = getTableConfig(table);
  const out: Ix[] = [];
  for (const ix of cfg.indexes) {
    const c: any = ix.config;
    let cols: string[] | null = [];
    for (const col of c.columns) {
      if (cols === null) break;
      // An IndexedColumn carries its column name; an SQL expression does not.
      if (typeof col?.name === "string") cols.push(colKey(col.name, col.indexConfig));
      else cols = null;
    }
    out.push({
      name: c.name, unique: !!c.unique, primary: false, method: c.method ?? "btree",
      pred: c.where ? dialect.sqlToQuery(c.where).sql : "", cols,
    });
  }
  for (const pk of cfg.primaryKeys) {
    out.push({ name: pk.getName(), unique: true, primary: true, method: "btree", pred: "", cols: pk.columns.map((c) => colKey(c.name)) });
  }
  for (const u of cfg.uniqueConstraints) {
    const cols = u.columns.map((c) => colKey(c.name));
    out.push({ name: u.name ?? `${cfg.name}_${u.columns.map((c) => c.name).join("_")}_unique`, unique: true, primary: false, method: "btree", pred: "", cols });
  }
  for (const col of cfg.columns) {
    if (col.primary) out.push({ name: `${cfg.name}_pkey`, unique: true, primary: true, method: "btree", pred: "", cols: [colKey(col.name)] });
    if (col.isUnique) out.push({ name: col.uniqueName ?? `${cfg.name}_${col.name}_unique`, unique: true, primary: false, method: "btree", pred: "", cols: [colKey(col.name)] });
  }
  return { table: cfg.name, indexes: out };
}

/** The live tool's PREFIX rule, plus exact duplicates, over one table. */
function findRedundant(t: { table: string; indexes: Ix[] }): Finding[] {
  const out: Finding[] = [];
  for (const a of t.indexes) {
    if (a.unique || a.primary || a.cols === null) continue;   // a constraint is never the redundant one
    for (const b of t.indexes) {
      if (a === b || a.name === b.name || b.cols === null) continue;
      if (a.method !== b.method || a.pred !== b.pred) continue;
      if (a.cols.length > b.cols.length) continue;
      if (!a.cols.every((c, i) => c === b.cols![i])) continue;
      if (a.cols.length === b.cols.length) {
        // Two identical non-unique indexes: report the pair once.
        if (!b.unique && !b.primary && a.name > b.name) continue;
        out.push({ table: t.table, redundant: a.name, coveredBy: b.name, kind: "duplicate" });
      } else {
        out.push({ table: t.table, redundant: a.name, coveredBy: b.name, kind: "prefix" });
      }
    }
  }
  return out;
}

async function main() {
  console.log("\n=== the detector detects (a walker that reports nothing forever is not a gate) ===");
  {
    const probe = pgTable("prefix_probe", {
      a: varchar("a"), b: varchar("b"),
    }, (t) => [
      index("probe_a").on(t.a),
      index("probe_a_b").on(t.a, t.b),
      // Same columns, different row set: NOT redundant.
      index("probe_a_partial").on(t.a).where(sql`${t.a} IS NOT NULL`),
      // Same columns, different direction: NOT a prefix.
      index("probe_a_desc").on(t.a.desc()),
      // A constraint is never the redundant one, even as a strict prefix.
      uniqueIndex("probe_b_uniq").on(t.b),
      index("probe_b_c").on(t.b, t.a),
    ]);
    const f = findRedundant(describe(probe));
    ok(f.length === 1 && f[0].redundant === "probe_a" && f[0].coveredBy === "probe_a_b" && f[0].kind === "prefix",
      `self-check: (a) ⊂ (a, b) is the one finding — a partial index, a reversed direction and a unique index are not  [${f.map((x) => `${x.redundant}⊂${x.coveredBy}`).join(", ") || "none"}]`);
  }

  console.log("\n=== every table in shared/schema.ts ===");
  const schema: Record<string, unknown> = await import("../shared/schema");
  const tables = Object.values(schema).filter((v): v is PgTable => v instanceof PgTable);
  const described = tables.map(describe);
  const comparable = described.reduce((n, t) => n + t.indexes.filter((i) => i.cols !== null).length, 0);
  ok(tables.length >= 100, `${tables.length} tables read through getTableConfig — the scan found the schema`);
  ok(comparable >= 150, `${comparable} btree access paths compared (indexes, unique constraints, primary keys)`);

  const all = described.flatMap(findRedundant);
  const findings = all.filter((f) => !KEPT_BY_DESIGN.has(f.redundant) && !DEFERRED.has(f.redundant));
  for (const [name, why] of KEPT_BY_DESIGN) {
    ok(all.some((f) => f.redundant === name),
      `KEPT_BY_DESIGN entry ${name} still names a real prefix redundancy (${why}) — a stale exemption is removed, not inherited`);
  }
  for (const [name, why] of DEFERRED) {
    ok(all.some((f) => f.redundant === name),
      `DEFERRED entry ${name} is still a real finding (${why}) — once it is fixed this entry must go`);
  }
  ok(findings.length === 0,
    findings.length === 0
      ? "no declared index is a strict left-prefix, or an exact duplicate, of another btree on its table with the same predicate"
      : `${findings.length} redundant declaration(s) — each is a write on every row change that no query needs:\n` +
        findings.map((f) => `      ${f.table}: ${f.redundant} is a ${f.kind === "prefix" ? "strict prefix of" : "duplicate of"} ${f.coveredBy}`).join("\n"));

  console.log("\n=== a removal reaches existing installs, and a dropped index is not declared back ===");
  const migDir = join(root, "migrations");
  const droppedBy = new Map<string, string>();   // index name → migration file
  for (const f of readdirSync(migDir).filter((n) => n.endsWith(".sql")).sort()) {
    const text = readFileSync(join(migDir, f), "utf8");
    for (const m of text.matchAll(/DROP\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?"?([A-Za-z_][\w$]*)"?/gi)) droppedBy.set(m[1].toLowerCase(), f);
  }
  const declared = new Set(described.flatMap((t) => t.indexes.map((i) => i.name.toLowerCase())));
  const declaredBack = [...droppedBy].filter(([name]) => declared.has(name));
  ok(droppedBy.size > 0, `${droppedBy.size} index(es) are dropped by a migration — the parse still finds them`);
  ok(declaredBack.length === 0,
    declaredBack.length === 0
      ? "none of them is still declared in shared/schema.ts (push would build it again on the next schema change, and db-push.cjs would restore it on every upgrade)"
      : `dropped by a migration yet still declared: ${declaredBack.map(([n, f]) => `${n} (${f})`).join(", ")}`);

  // The audit's four, and the duplicate found on the way, by name: removed from
  // the schema so a fresh install never builds them, AND dropped by a migration
  // so an install that already has them loses them too. Either half alone
  // leaves the estate split. idx_users_email is also created at runtime by
  // server/dbOptimize.ts, whose list is the third place an index can come from.
  // Comments stripped first: the file is allowed to SAY why the index is gone.
  const optimize = readFileSync(join(root, "server", "dbOptimize.ts"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1 ");
  ok(!/\bidx_users_email\b/.test(optimize),
    "idx_users_email is not in server/dbOptimize.ts either (boot would rebuild what the migration dropped)");
  for (const name of ["idx_security_events_created", "idx_security_events_tenant", "idx_user_tenant_grants_user", "idx_agent_identities_tenant", "idx_users_email"]) {
    ok(!declared.has(name) && droppedBy.has(name),
      `${name}: not declared, and dropped by ${droppedBy.get(name) ?? "NO migration"}`);
  }

  console.log(`\nschema-index-prefix-redundancy: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Every declared index answers a query no other index on its table already answers.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
