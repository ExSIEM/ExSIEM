/**
 * The shipped data-field catalog reaches an install.
 *
 * WHAT WENT WRONG. dataFieldCatalog.ts is the product's field vocabulary and
 * grew 82 → 594 → 1,065. Nothing ever installed it except a button on the Data
 * Fields page: no startup seeder, no migration, no seeder module. So a fresh
 * install had zero built-in fields until somebody pressed it, and an install
 * that pressed it once was frozen at that day's catalog. A production install
 * sat at 82 for months while the README, the release notes and the page all
 * said 1,065 — and nothing in the product compared the two, so nothing could
 * say so.
 *
 * Every assertion below is one of the ways that stayed invisible:
 *   1. the seeder is WIRED into startup (the whole failure was that it wasn't);
 *   2. an empty install ends up with the entire catalog;
 *   3. a partial install is topped up and existing rows are left alone;
 *   4. a complete install writes nothing, so restarts are free;
 *   5. rows land in GLOBAL scope, or a new tenant sees an empty catalog;
 *   6. two seeders racing insert the catalog ONCE — there is no unique
 *      constraint on (tenant_id, field_name) to catch a duplicate;
 *   7. a name already present globally is never inserted twice, even when the
 *      existing row is not marked built-in;
 *   8. the stats endpoint reports what the build ships, which is what lets the
 *      page say "82 of 1,065" instead of a bare, complete-looking 82.
 *
 * Run: npx tsx tests/data-field-catalog-installed.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { BUILT_IN_DATA_FIELDS, BUILT_IN_DATA_FIELD_COUNT, type BuiltInDataField } from "../server/dataFieldCatalog";
import { seedBuiltInDataFields, SEED_CHUNK, type DataFieldSeedStore } from "../server/dataFieldSeeder";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** An in-memory install. `rows` is the data_fields table, global scope only. */
function fakeStore(seed: { fieldName: string; isBuiltIn?: boolean }[] = []) {
  const rows = [...seed];
  let inserts = 0;
  let inside = false;
  let lockViolations = 0;
  // Models the real store's transaction-scoped advisory lock: the second caller
  // WAITS rather than proceeding. `inside` is the assertion, not the mechanism —
  // if this ever lets two bodies overlap, lockViolations catches it. Drop the
  // chaining and this fake reproduces the unserialised bug exactly: both runs
  // read an empty install and the catalog is inserted twice.
  let chain: Promise<unknown> = Promise.resolve();
  const store: DataFieldSeedStore = {
    async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
      const run = chain.then(async () => {
        if (inside) lockViolations++;
        inside = true;
        try { return await fn(); } finally { inside = false; }
      });
      chain = run.catch(() => undefined);
      return run as Promise<T>;
    },
    async installedGlobalNames() { return rows.map((r) => r.fieldName); },
    async insertGlobal(batch: BuiltInDataField[]) {
      inserts++;
      for (const f of batch) rows.push({ fieldName: f.fieldName, isBuiltIn: true });
    },
  };
  return { store, rows, get inserts() { return inserts; }, get lockViolations() { return lockViolations; } };
}

console.log("\n=== 1. the seeder is wired into startup ===");
{
  // Comment lines are stripped and the call must START a statement. A bare
  // "does the name appear anywhere" regex passes on `// seedBuiltIn...()` and on
  // `void 0 && seedBuiltIn...()`, which is how an assertion survives the
  // deletion of the behaviour it pins — this file went red on exactly that
  // before the anchor was added.
  const indexRaw = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
  const index = indexRaw.split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  ok(/from\s+"\.\/dataFieldSeeder"/.test(index), "server/index.ts imports the data-field seeder");
  ok(/^\s*seedBuiltInDataFieldsOnStartup\(\)\s*\.then\(/m.test(index),
    "…and calls seedBuiltInDataFieldsOnStartup() as a live statement — an unwired seeder is the exact defect this file exists for");
  // It has to sit with the other boot seeds, which are worker-gated; a seeder
  // run by every worker would multiply the catalog by the worker count.
  const seedBlock = index.indexOf("seedOutOfBoxRules(");
  const ours = index.indexOf("seedBuiltInDataFieldsOnStartup(");
  ok(seedBlock > 0 && ours > seedBlock,
    "…inside the worker-gated startup seed block, beside the rule and playbook seeds");
}

console.log("\n=== 2. an empty install receives the whole catalog ===");
{
  const f = fakeStore();
  const r = await seedBuiltInDataFields(f.store);
  ok(r.total === BUILT_IN_DATA_FIELD_COUNT, `reports the catalog size (${r.total})`);
  ok(r.seeded === BUILT_IN_DATA_FIELD_COUNT, `installs every entry (${r.seeded})`);
  ok(r.skipped === 0, "nothing skipped on an empty install");
  ok(f.rows.length === BUILT_IN_DATA_FIELD_COUNT, `the store holds ${BUILT_IN_DATA_FIELD_COUNT} rows afterwards (${f.rows.length})`);
  const names = new Set(f.rows.map((r2) => r2.fieldName));
  ok(names.size === BUILT_IN_DATA_FIELD_COUNT, "…with no duplicate names");
  ok(BUILT_IN_DATA_FIELDS.every((c) => names.has(c.fieldName)), "…and every catalog name is present");
  ok(f.inserts === Math.ceil(BUILT_IN_DATA_FIELD_COUNT / SEED_CHUNK),
    `written in chunks of ${SEED_CHUNK}, not one oversized statement (${f.inserts} inserts)`);
}

console.log("\n=== 3. the 82-field install is topped up, not rewritten ===");
{
  // Exactly the shape of the install that prompted this: an old, smaller seed.
  const old = BUILT_IN_DATA_FIELDS.slice(0, 82).map((c) => ({ fieldName: c.fieldName, isBuiltIn: true }));
  const f = fakeStore(old);
  const r = await seedBuiltInDataFields(f.store);
  ok(r.seeded === BUILT_IN_DATA_FIELD_COUNT - 82, `installs only what is missing (${r.seeded})`);
  ok(r.skipped === 82, `leaves the 82 already there alone (${r.skipped})`);
  ok(f.rows.length === BUILT_IN_DATA_FIELD_COUNT, "the install ends at the full catalog");
  ok(new Set(f.rows.map((x) => x.fieldName)).size === BUILT_IN_DATA_FIELD_COUNT, "…with no name inserted twice");
}

console.log("\n=== 4. a complete install writes nothing ===");
{
  const all = BUILT_IN_DATA_FIELDS.map((c) => ({ fieldName: c.fieldName, isBuiltIn: true }));
  const f = fakeStore(all);
  const r = await seedBuiltInDataFields(f.store);
  ok(r.seeded === 0, "nothing to install");
  ok(f.inserts === 0, "…and no INSERT is issued at all, so a restart costs one SELECT");
  ok(f.rows.length === BUILT_IN_DATA_FIELD_COUNT, "row count unchanged");
}

console.log("\n=== 5. rows land in global scope ===");
{
  // The store is the only thing that decides scope, so assert it at the source:
  // the DB store must write tenantId null, or every new tenant starts empty and
  // the catalog gets multiplied by the tenant count.
  const src = readFileSync(join(ROOT, "server", "dataFieldSeeder.ts"), "utf8");
  ok(/tenantId:\s*null/.test(src), "dbDataFieldSeedStore inserts with tenantId null (visible to every tenant)");
  ok(/isNull\(dataFields\.tenantId\)/.test(src), "…and reads existing names from global scope, not a tenant's");
  ok(/isBuiltIn:\s*true/.test(src), "…marking them built-in, which is what the page counts");
  // The seed ROUTE filters its existing-name check on is_built_in, which would
  // let a hand-made global field of the same name collect a duplicate. The
  // startup store must read every global name, not just the built-in ones.
  // Anchor INSIDE dbDataFieldSeedStore. Slicing from the first occurrence of the
  // method name lands in the interface declaration instead, where the text can
  // never contain a query — an assertion that cannot fail, which is what this
  // one was until reintroducing the filter left it green.
  const storeSrc = src.slice(src.indexOf("export function dbDataFieldSeedStore"));
  const readQuery = storeSrc.slice(storeSrc.indexOf("installedGlobalNames()"), storeSrc.indexOf("insertGlobal("));
  ok(!/isBuiltIn/.test(readQuery),
    "…and its existing-name read does NOT filter on isBuiltIn, so a custom global field is never duplicated");
}

console.log("\n=== 6. two seeders racing install the catalog once ===");
{
  // Every node's worker 1 runs the boot seeds. There is NO unique constraint on
  // (tenant_id, field_name) — the seed route's onConflictDoNothing has no
  // conflict target — so an unserialised race inserts the catalog twice rather
  // than failing loudly.
  const f = fakeStore();
  const [a, b] = await Promise.all([
    seedBuiltInDataFields(f.store),
    seedBuiltInDataFields(f.store),
  ]);
  ok(f.lockViolations === 0, "the two runs never overlap — the read and the writes are serialised");
  ok(a.seeded + b.seeded === BUILT_IN_DATA_FIELD_COUNT,
    `between them they install the catalog exactly once (${a.seeded} + ${b.seeded})`);
  ok(f.rows.length === BUILT_IN_DATA_FIELD_COUNT, `the install holds ${BUILT_IN_DATA_FIELD_COUNT} rows, not double (${f.rows.length})`);
  ok(new Set(f.rows.map((x) => x.fieldName)).size === f.rows.length, "…and not one duplicated name");
  const src = readFileSync(join(ROOT, "server", "dataFieldSeeder.ts"), "utf8");
  ok(/pg_advisory_xact_lock/.test(src), "the real store takes a transaction-scoped advisory lock");
}

console.log("\n=== 7. an existing global name is never duplicated, built-in or not ===");
{
  // A hand-made global field sharing a catalog name must suppress the insert.
  // The seed ROUTE filters on is_built_in and would insert a second row here.
  const custom = [{ fieldName: BUILT_IN_DATA_FIELDS[0].fieldName, isBuiltIn: false }];
  const f = fakeStore(custom);
  const r = await seedBuiltInDataFields(f.store);
  ok(r.seeded === BUILT_IN_DATA_FIELD_COUNT - 1, `the custom row counts as present (${r.seeded} installed)`);
  ok(f.rows.filter((x) => x.fieldName === BUILT_IN_DATA_FIELDS[0].fieldName).length === 1,
    `${BUILT_IN_DATA_FIELDS[0].fieldName} appears exactly once, not twice`);
}

console.log("\n=== 8. the stats endpoint reports what the build ships ===");
{
  const routes = readFileSync(join(ROOT, "server", "routes", "productionSiem.ts"), "utf8");
  const statsAt = routes.indexOf('router.get("/data-fields/stats"');
  ok(statsAt > 0, "GET /data-fields/stats exists");
  const body = routes.slice(statsAt, statsAt + 2000);
  ok(/catalogTotal:\s*BUILT_IN_DATA_FIELD_COUNT/.test(body),
    "…and returns catalogTotal from the catalog, so the page can compare installed against shipped");

  const page = readFileSync(join(ROOT, "client", "src", "pages", "data-fields.tsx"), "utf8");
  ok(/catalogTotal/.test(page), "the Data Fields page reads catalogTotal");
  ok(/missingBuiltIn/.test(page), "…computes the shortfall");
  ok(/Install \$\{missingBuiltIn\} Missing Standard Field/.test(page),
    "…and the button names the number missing instead of reading \"Update Standard Fields\" at 82 of 1,065");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
