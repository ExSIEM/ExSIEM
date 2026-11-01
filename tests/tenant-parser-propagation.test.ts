/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 2b: policy propagation of CUSTOM PARSERS — a
 * parent's parser parsing the events of every tenant below it from the
 * parent's ONE custom_parsers row, compiled ONCE and referenced from each
 * child's bucket, never copied — driven through the REAL routes over HTTP
 * and the REAL parser engine (server/customParserEngine.ts) against a real
 * database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent, owns parser X marked "applies to child tenants")
 *     ├── PM (middle parent) ── L (leaf)
 *     └── PS (sibling parent) ── S1
 *     U  (unrelated top-level tenant)
 *
 * What it proves:
 *
 *   1. After a refresh, L's and S1's compiled buckets hold X — the SAME
 *      object as GP's bucket (reference equality) — and U's does not. A line
 *      of L's stream parses with X (source and the extracted field as X
 *      defines them); the same line in U parses with nothing. The match
 *      counter lands on GP's row.
 *   2. Editing X in GP changes what L's next refresh parses; the table holds
 *      exactly one X and the children own no parser at all.
 *   3. Propagation off on GP → PM drops X from L's bucket at the next refresh
 *      (the hierarchy change marks the cache stale at once) while S1 keeps
 *      it; back on restores L.
 *   4. With parent_visible_to_child off, L's API lists X nowhere (list, by
 *      id, PATCH, DELETE, opt-out are 404) while its stats count it
 *      (inheritedParserCount, effectiveParserCount); one visible link is not
 *      enough. Visible, X is listed read-only (GP's NAME, L's tenant id, no
 *      author, no match counter) and PATCH / DELETE answer 403
 *      inherited_parser_read_only.
 *   5. Opt-out: refused (403) while GP does not allow it; honoured when it
 *      does (X leaves L's bucket, S1 keeps it); visible to GP by tenant name;
 *      undone with DELETE; not honoured once GP withdraws the allowance.
 *   6. A platform-global (NULL-tenant) parser is untouched: still in every
 *      tenant's dispatch, still "Global" in every list, no propagation flags.
 *   7. U never sees X. No response L receives contains GP's or PM's tenant
 *      id, PM's name, or GP's author's user id.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-parser-propagation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-parser-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-parser-gate-field-key-fedcba9876543210-xyz";
process.env.EXSIEM_OFFLINE ??= "true";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const decomment = (s: string) => s.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\ntenant-parser-propagation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

console.log("\n── 0. the schema, the migration and the engine ──");
{
  const schema = read("shared/schema.ts");
  const block = schema.slice(schema.indexOf('export const customParsers = pgTable("custom_parsers"'), schema.indexOf("export const insertCustomParserSchema"));
  ok(/appliesToChildren: boolean\("applies_to_children"\)\.notNull\(\)\.default\(false\)/.test(block)
    && /childMayDisable: boolean\("child_may_disable"\)\.notNull\(\)\.default\(false\)/.test(block),
    "custom_parsers declares applies_to_children and child_may_disable, both default false");
  const mig = read("migrations/0043_policy_propagation_content.sql");
  ok(/ALTER TABLE custom_parsers ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && /ALTER TABLE custom_parsers ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false/.test(mig),
    "migrations/0043 adds both flags idempotently");
  const engine = decomment(read("server/customParserEngine.ts"));
  ok(/const plan = await loadPropagationPlan\(PARSER_CONTENT\);/.test(engine) && /if \(list\) list\.push\(p\); else tenantBucket\.set\(target, \[p\]\);/.test(engine),
    "the refresh places the SAME compiled parser object in each reached child's bucket (no recompile per child)");
  ok(/onHierarchyInvalidated\(\(\) => \{ lastRefresh = 0; \}\);/.test(engine) && /if \(contentType !== PARSER_CONTENT\) return;\s*lastRefresh = 0;/.test(engine),
    "a hierarchy change or a parser opt-out marks the compiled set stale on this worker");
  ok(!/getHierarchy\(|propagationTargets\(/.test(engine.slice(engine.indexOf("export function tryCustomParsers"))), "the per-line dispatch never consults the hierarchy: the buckets are built at refresh");
}

if (!requireLiveDb("the tenant parser-propagation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));

const MARK = randomUUID().slice(0, 8);
const T = { GP: `tx-${MARK}-gp`, PM: `tx-${MARK}-pm`, L: `tx-${MARK}-l`, PS: `tx-${MARK}-ps`, S1: `tx-${MARK}-s1`, U: `tx-${MARK}-u` };
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PM]: `Middle Parent ${MARK}`, [T.L]: `Leaf Tenant ${MARK}`,
  [T.PS]: `Sibling Parent ${MARK}`, [T.S1]: `Sibling Child ${MARK}`, [T.U]: `Unrelated ${MARK}`,
};
const U = { SUPER: randomUUID(), GP_ADMIN: randomUUID(), L_ADMIN: randomUUID(), S1_ADMIN: randomUUID(), U_ADMIN: randomUUID() };
const allTenants = Object.values(T);
const X_NAME = `Propagated parser ${MARK}`;
const G_NAME = `Global parser ${MARK}`;
const MARKER = `GATEMARK${MARK.replace(/-/g, "")}`;
const LINE = `${MARKER} src=10.1.2.3 user=alice action=allow`;

async function cleanup() {
  await pool.query(`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM custom_parsers WHERE name = $1`, [G_NAME]).catch(() => {});
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [Object.values(U)]).catch(() => {});
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [allTenants])).rows.map((r: any) => r.id);
  if (left.length) console.log(`  ⚠ cleanup left tenants behind: ${left.join(", ")}`);
}

const app = express();
app.use(express.json());
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
const engine = await import("../server/customParserEngine");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

const leafTexts: Array<{ what: string; text: string }> = [];
async function call(as: string | null, method: string, path: string, opts: { body?: unknown; tenant?: string } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest" };
  if (as) headers["x-test-as"] = as;
  if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  if (as === U.L_ADMIN) leafTexts.push({ what: `${method} ${path}`, text });
  return { status: r.status, json, text };
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const bucket = (t: string) => engine._tenantBucketIdsForTests(t);
const matchCount = async () => Number((await pool.query(`SELECT match_count FROM custom_parsers WHERE name = $1`, [X_NAME])).rows[0]?.match_count ?? -1);

let xId = "";
try {
  await cleanup();
  for (const id of allTenants) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`, [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.U);
  await mkUser(U.GP_ADMIN, "admin", T.GP);
  await mkUser(U.L_ADMIN, "admin", T.L);
  await mkUser(U.S1_ADMIN, "admin", T.S1);
  await mkUser(U.U_ADMIN, "admin", T.U);
  // A platform-global parser for a line no one else claims, to show it is untouched.
  await pool.query(`INSERT INTO custom_parsers (tenant_id, name, is_enabled, priority, detect_regex, detect_contains, field_rules, default_source, default_category)
    VALUES (NULL, $1, true, 900, $2, $2, '[]'::jsonb, 'gate-global', 'test')`, [G_NAME, `GLOBALMARK${MARK.replace(/-/g, "")}`]);

  console.log("\n── 1. the estate, and one propagated parser ──");
  {
    const put = (child: string, parent: string) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent } });
    const r = [await put(T.PM, T.GP), await put(T.L, T.PM), await put(T.PS, T.GP), await put(T.S1, T.PS)];
    ok(r.every((x) => x.status === 200), `four PUT …/parent calls answer 200 (${r.map((x) => x.status).join(",")})`);
    const created = await call(U.GP_ADMIN, "POST", "/api/custom-parsers", {
      body: {
        name: X_NAME, priority: 50, detectRegex: MARKER, detectContains: MARKER,
        fieldRules: [{ field: "sourceIp", regex: "src=([0-9.]+)", group: 1 }, { field: "user", regex: "user=(\\\\w+)", group: 1 }],
        defaultSource: "gate-parser", defaultCategory: "firewall", appliesToChildren: true, childMayDisable: false,
      },
    });
    xId = created.json?.id ?? "";
    ok(created.status === 201 && xId && created.json?.appliesToChildren === true && created.json?.childMayDisable === false,
      `GP's admin creates X with "applies to child tenants" on (${created.status}; appliesToChildren=${created.json?.appliesToChildren})`);
    const db = (await pool.query(`SELECT tenant_id, applies_to_children FROM custom_parsers WHERE name = $1`, [X_NAME])).rows;
    ok(db.length === 1 && db[0].tenant_id === T.GP && db[0].applies_to_children === true, "…stored once, under GP, with the flag");
  }

  console.log("\n── 2. X parses the events of every tenant below GP, never U's; one compiled object; the counter on GP's row ──");
  {
    await engine.refreshCustomParsers();
    ok(bucket(T.L).includes(`${xId}*`) && bucket(T.S1).includes(`${xId}*`) && bucket(T.PM).includes(`${xId}*`) && bucket(T.PS).includes(`${xId}*`),
      `L's, PM's, PS's and S1's buckets carry X, marked inherited (L: ${bucket(T.L).join(", ")})`);
    ok(!bucket(T.U).includes(`${xId}*`) && bucket(T.GP).includes(xId), "…U's does not; GP's carries it as its own");
    const gpObj = engine._tenantBucketForTests(T.GP).find((p) => p.id === xId);
    const lObj = engine._tenantBucketForTests(T.L).find((p) => p.id === xId);
    const s1Obj = engine._tenantBucketForTests(T.S1).find((p) => p.id === xId);
    ok(gpObj !== undefined && lObj === gpObj && s1Obj === gpObj, "the object in L's and S1's buckets IS GP's compiled parser (reference equality — compiled once, never per child)");
    const c0 = await matchCount();
    const parsedL = engine.tryCustomParsers(LINE, T.L);
    ok(parsedL?.source === "gate-parser" && parsedL?.category === "firewall" && parsedL?.sourceIp === "10.1.2.3",
      `a line of L's stream parses with X: source ${parsedL?.source}, sourceIp ${parsedL?.sourceIp}`);
    const parsedS1 = engine.tryCustomParsers(LINE, T.S1);
    ok(parsedS1?.source === "gate-parser", "…and a line of S1's stream too");
    ok(engine.tryCustomParsers(LINE, T.U) === null, "the same line in U parses with nothing");
    ok(engine.tryCustomParsers(LINE, T.GP)?.source === "gate-parser", "…and in GP itself with X");
    await sleep(400);
    const c1 = await matchCount();
    ok(c1 === c0 + 3, `GP's row — the owner's — counts the three matches (${c0} → ${c1})`);
    ok((await pool.query(`SELECT count(*)::int AS n FROM custom_parsers WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1, T.U]])).rows[0].n === 0, "no parser row was written to any other tenant");
    const stats = await call(U.L_ADMIN, "GET", "/api/custom-parsers/stats");
    ok(stats.json?.scope === "tenant" && stats.json?.tenantParserCount === 0 && stats.json?.inheritedParserCount === 1
      && stats.json?.effectiveParserCount === 1 + stats.json?.effectiveGlobalParserCount && stats.json?.effectiveGlobalParserCount >= 1,
      `L's stats: 0 own, 1 inherited, ${stats.json?.effectiveGlobalParserCount} global, effective ${stats.json?.effectiveParserCount}`);
    const g = engine.tryCustomParsers(`GLOBALMARK${MARK.replace(/-/g, "")} hello`, T.L);
    ok(g?.source === "gate-global" && engine.tryCustomParsers(`GLOBALMARK${MARK.replace(/-/g, "")} hello`, T.U)?.source === "gate-global", "the platform-global parser still parses for L and for U alike");
  }

  console.log("\n── 3. GP edits X once; L follows at the next refresh; nothing is copied ──");
  {
    const patch = await call(U.GP_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { defaultSource: "gate-parser-v2" } });
    ok(patch.status === 200 && patch.json?.defaultSource === "gate-parser-v2", `GP's admin changes X's default source (${patch.status})`);
    ok(engine.tryCustomParsers(LINE, T.L)?.source === "gate-parser-v2", "L's stream parses with the new definition (the route hot-reloaded the set)");
    const n = (await pool.query(`SELECT count(*)::int AS n FROM custom_parsers WHERE name = $1`, [X_NAME])).rows[0].n;
    const inChildren = (await pool.query(`SELECT count(*)::int AS n FROM custom_parsers WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1]])).rows[0].n;
    ok(n === 1 && inChildren === 0, `the table holds exactly one X and the children own no parser at all (${n} X, ${inChildren} in children)`);
  }

  console.log("\n── 4. a disabled link cuts the subtree below it ──");
  {
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: false } });
    ok(off.status === 200, `propagation off on GP → PM (${off.status})`);
    await engine.refreshCustomParsers();
    ok(!bucket(T.L).includes(`${xId}*`) && !bucket(T.PM).includes(`${xId}*`) && bucket(T.S1).includes(`${xId}*`),
      `at the next refresh X reaches S1 but neither PM nor L (L: ${bucket(T.L).join(", ") || "empty"})`);
    ok(engine.tryCustomParsers(LINE, T.L) === null && engine.tryCustomParsers(LINE, T.S1)?.source === "gate-parser-v2", "L's line no longer parses; S1's still does");
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: true } });
    await engine.refreshCustomParsers();
    ok(on.status === 200 && bucket(T.L).includes(`${xId}*`) && engine.tryCustomParsers(LINE, T.L)?.source === "gate-parser-v2", "turned back on, L is reached again at the next refresh");
  }

  console.log("\n── 5. what the leaf sees: nothing until the links say so, then read-only ──");
  {
    const list = await call(U.L_ADMIN, "GET", "/api/custom-parsers");
    ok(list.status === 200 && !(list.json ?? []).some((p: any) => p.id === xId) && (list.json ?? []).some((p: any) => p.name === G_NAME && p.tenantId === null),
      "with parent_visible_to_child off, L's list shows the global parser but no inherited one");
    ok((await call(U.L_ADMIN, "GET", `/api/custom-parsers/${xId}`)).status === 404, "GET /:id is 404 in L");
    ok((await call(U.L_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { isEnabled: false } })).status === 404, "PATCH is 404 in L");
    ok((await call(U.L_ADMIN, "DELETE", `/api/custom-parsers/${xId}`)).status === 404, "DELETE is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/custom-parsers/${xId}/opt-out`, { body: {} })).status === 404, "opt-out is 404 in L: a hidden parser is not acknowledged");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.L}/link`, { body: { parentVisibleToChild: true } });
    ok(!((await call(U.L_ADMIN, "GET", "/api/custom-parsers")).json ?? []).some((p: any) => p.id === xId), "PM → L visible but GP → PM not: X stays hidden in L (every link on the path must allow it)");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });
    const shown = await call(U.L_ADMIN, "GET", "/api/custom-parsers");
    const row = (shown.json ?? []).find((p: any) => p.id === xId);
    ok(row && row.inherited === true && row.readOnly === true && row.inheritedFrom === NAME[T.GP] && row.tenantId === T.L && row.createdBy === null && row.matchCount === null && row.childMayDisable === false,
      `with both links visible, L lists X read-only, "inherited from ${row?.inheritedFrom}", under L's own tenant id, no author, no estate-wide match count`);
    const byId = await call(U.L_ADMIN, "GET", `/api/custom-parsers/${xId}`);
    ok(byId.status === 200 && byId.json?.inherited === true && byId.json?.tenantId === T.L, `GET /:id answers the inherited parser read-only (${byId.status})`);
    for (const [label, r] of [
      ["PATCH the default source", await call(U.L_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { defaultSource: "no" } })],
      ["PATCH isEnabled (the enable toggle)", await call(U.L_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { isEnabled: false } })],
      ["DELETE", await call(U.L_ADMIN, "DELETE", `/api/custom-parsers/${xId}`)],
    ] as const) {
      ok(r.status === 403 && r.json?.error === "inherited_parser_read_only" && String(r.json?.message).includes(NAME[T.GP]),
        `${label} in L → 403 inherited_parser_read_only naming ${NAME[T.GP]} (${r.status} ${r.json?.error})`);
    }
    const still = (await pool.query(`SELECT is_enabled, default_source FROM custom_parsers WHERE id = $1`, [xId])).rows[0];
    ok(still?.is_enabled === true && still?.default_source === "gate-parser-v2", "…and X is untouched");
  }

  console.log("\n── 6. opt-out: parent-controlled ──");
  {
    const refused = await call(U.L_ADMIN, "POST", `/api/custom-parsers/${xId}/opt-out`, { body: { reason: "we have our own" } });
    ok(refused.status === 403 && refused.json?.error === "child_may_not_disable", `L cannot opt out while GP does not allow it (${refused.status} ${refused.json?.error})`);
    const allow = await call(U.GP_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { childMayDisable: true } });
    ok(allow.status === 200 && allow.json?.childMayDisable === true, `GP allows children to disable X (${allow.status})`);
    const opted = await call(U.L_ADMIN, "POST", `/api/custom-parsers/${xId}/opt-out`, { body: { reason: "we have our own" } });
    ok(opted.status === 200 && opted.json?.optedOut === true && opted.json?.parserId === xId, `L opts out (${opted.status})`);
    const rec = (await pool.query(`SELECT content_type, content_id, opted_out_by, reason FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0];
    ok(rec?.content_type === "custom_parser" && rec?.content_id === xId && rec?.opted_out_by === U.L_ADMIN, "…recorded under content_type custom_parser with who, what and why");
    ok((await call(U.S1_ADMIN, "POST", `/api/custom-parsers/${xId}/opt-out`, { body: {} })).status === 404, "S1 (links not visible) still gets 404: visibility governs the API, however the allowance is set");
    await engine.refreshCustomParsers();
    ok(!bucket(T.L).includes(`${xId}*`) && bucket(T.S1).includes(`${xId}*`), "at the next refresh X leaves L's bucket — and stays in S1's");
    ok(engine.tryCustomParsers(LINE, T.L) === null && engine.tryCustomParsers(LINE, T.S1)?.source === "gate-parser-v2", "L's line no longer parses with X; S1's still does");
    const leafRow = (await call(U.L_ADMIN, "GET", "/api/custom-parsers")).json?.find?.((p: any) => p.id === xId);
    ok(leafRow?.optedOut === true && leafRow?.childMayDisable === true, "L's list marks X as opted out, with the opt-out control available");
    const gpView = await call(U.GP_ADMIN, "GET", `/api/custom-parsers/${xId}/opt-outs`);
    ok(gpView.status === 200 && gpView.json?.optOuts?.length === 1 && gpView.json.optOuts[0].tenantName === NAME[T.L] && gpView.json.optOuts[0].reason === "we have our own",
      `GP sees the opt-out, by L's name, with the reason (${gpView.status})`);
    const gpList = (await call(U.GP_ADMIN, "GET", "/api/custom-parsers")).json?.find?.((p: any) => p.id === xId);
    ok(gpList?.appliesToChildren === true && gpList?.inheritedBy === 4 && gpList?.optOutCount === 1 && gpList?.inherited === false,
      `GP's list says X applies to 4 tenants below, 1 opted out (${gpList?.inheritedBy}/${gpList?.optOutCount})`);
    const overview = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const node = (id: string) => overview.json?.nodes?.find((n: any) => n.id === id)?.propagation?.types?.parsers;
    ok(node(T.GP)?.propagated === 1 && node(T.L)?.inherited === 1 && node(T.L)?.optedOut === 1 && node(T.S1)?.optedOut === 0,
      `the overview, per type: GP propagates 1 parser; L inherits 1 and opted out of 1 (${JSON.stringify({ gp: node(T.GP), l: node(T.L) })})`);
    await call(U.GP_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { childMayDisable: false } });
    ok(bucket(T.L).includes(`${xId}*`), "GP withdraws the allowance: X is back in L's bucket, the recorded opt-out notwithstanding");
    await call(U.GP_ADMIN, "PATCH", `/api/custom-parsers/${xId}`, { body: { childMayDisable: true } });
    const back = await call(U.L_ADMIN, "DELETE", `/api/custom-parsers/${xId}/opt-out`);
    ok(back.status === 200 && back.json?.changed === true, `L opts back in (${back.status})`);
    await engine.refreshCustomParsers();
    ok(bucket(T.L).includes(`${xId}*`) && engine.tryCustomParsers(LINE, T.L)?.source === "gate-parser-v2", "…and X parses L's stream again");
  }

  console.log("\n── 7. the unrelated tenant, the delete, the global parser, and the leak scan ──");
  {
    ok(!((await call(U.U_ADMIN, "GET", "/api/custom-parsers")).json ?? []).some((p: any) => p.id === xId), "U's list never shows X");
    ok((await call(U.U_ADMIN, "GET", `/api/custom-parsers/${xId}`)).status === 404, "…and cannot read it by id");
    const glob = (await call(U.U_ADMIN, "GET", "/api/custom-parsers")).json?.find?.((p: any) => p.name === G_NAME);
    ok(glob?.tenantId === null && glob?.appliesToChildren === false && glob?.inherited === false, "the platform-global parser is listed for U as Global, with no propagation flag");
    const del = await call(U.GP_ADMIN, "DELETE", `/api/custom-parsers/${xId}`);
    ok(del.status === 200 && (await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE content_id = $1`, [xId])).rows[0].n === 0,
      `GP deletes X (${del.status}) and its children's opt-outs go with it`);
    ok(!bucket(T.L).includes(`${xId}*`), "…and L's bucket drops it (the route hot-reloaded the set)");
    const forbidden: Array<[string, string]> = [["GP's tenant id", T.GP], ["PM's tenant id", T.PM], ["PM's name", NAME[T.PM]], ["GP admin's user id", U.GP_ADMIN], ["PS's tenant id", T.PS]];
    for (const [what, needle] of forbidden) {
      const hit = leafTexts.find((t) => t.text.includes(needle));
      ok(!hit, `${what} appears in none of L's ${leafTexts.length} responses${hit ? ` (found in ${hit.what})` : ""}`);
    }
    ok(leafTexts.some((t) => t.text.includes(NAME[T.GP])), "…while the owner's NAME is what L is shown");
  }
} catch (e: any) {
  ok(false, `the gate threw: ${e?.stack ?? e}`);
} finally {
  await cleanup().catch((e) => console.log(`cleanup: ${e?.message ?? e}`));
  server.close();
  await pool.end().catch(() => {});
}
finish();
