/** ExSIEM — release regression test. */
/**
 * Q12 (Assessment 110): a document path through an ARRAY OF OBJECTS reads the
 * same events on PostgreSQL as on the historical tiers.
 *
 * `np.user.name` over `user: [{name:"alice"},{name:"bob"}]`: the in-memory
 * evaluator every historical tier uses (documentFilterMatches →
 * readPayloadPath) reads the members — ["alice","bob"] — and `= bob` matches.
 * PostgreSQL's `normalized_payload #> '{user,name}'` stops at the array and
 * reads NULL, so the same event was missing from every hot/warm answer while
 * the field table offered `user.name = bob` as a pivot on it.
 *
 * The gate is differential AND exact: every (path × operator) cell below is
 * run as the SQL the engine compiles (buildCondition, against real rows in
 * security_logs) and as the in-memory predicate, over the same documents, and
 * the two event-id sets must be equal; the headline cells are also pinned to
 * the exact id set they must return. One end-to-end query goes through
 * executeExQL.
 *
 * Not claimed: parity for members that are themselves objects or arrays under
 * a text operator (SQL compares their JSON text, memory "[object Object]"), for
 * `= true/false` against numeric members, or for numeric spellings outside
 * -?digits(.digits) — none occur in the matrix and none changed here.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-document-array-path-parity.test.ts
 */
await import("../server/bootTimezone"); // the server's clock: `last 1h` and the fixture's Dates agree
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ??= "ab".repeat(32);
process.env.EXSIEM_OFFLINE ??= "true";
const LIVE = requireLiveDb("document array path parity");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { readPayloadPath } = await import("../server/exqlPayloadFields");
const { documentPathNodeSql } = await import("../server/exqlDocumentPathSql");

console.log("\n── the in-memory reading (the definition) ──");
{
  const doc = { user: [{ name: "alice" }, { name: "bob" }], dns: { answers: [{ data: "1.1.1.1" }, { data: "2.2.2.2" }] } };
  ok(JSON.stringify(readPayloadPath(doc, "user.name")) === '["alice","bob"]', "user.name over an object array reads every member");
  ok(readPayloadPath(doc, "dns.answers.1.data") === "2.2.2.2", "a numeric segment indexes the array");
  ok(readPayloadPath({}, "constructor") === undefined && readPayloadPath({ a: [1, 2] }, "a.length") === undefined,
    "inherited properties are not fields (constructor, an array's length)");
  ok(documentPathNodeSql("normalized_payload", ["3", "0"]) === "normalized_payload #> '{3,0}'", "a path of indexes only is the plain #> (no member-wise step can occur)");
  ok(/^\(CASE WHEN jsonb_typeof\(normalized_payload\) = 'array' OR jsonb_typeof\(normalized_payload #> '\{user\}'\) = 'array' THEN/.test(documentPathNodeSql("normalized_payload", ["user", "name"])),
    "user.name walks member-wise only when the document or `user` is an array, else the plain #>");
  let threw = false;
  try { documentPathNodeSql("normalized_payload", ["user", "x'; DROP TABLE t; --"]); } catch { threw = true; }
  ok(threw, "a segment outside [A-Za-z0-9_] is refused, not embedded");
}

if (!LIVE) {
  console.log(`\n  document array path parity: ${passed} passed, ${failed} failed (database half skipped)`);
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const { db } = await import("../server/db");
const { securityLogs } = await import("../shared/schema");
const { and, eq } = await import("drizzle-orm");
const { _buildConditionForTests, documentFilterMatches, executeExQL } = await import("../server/exqlEngine") as any;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `q12-gate-${randomUUID().slice(0, 8)}`;

const DOCS: Record<string, unknown> = {
  "arr2": { user: [{ name: "alice", age: 25 }, { name: "bob", age: 40 }] },
  "arr1": { user: [{ name: "carol", age: 31 }] },
  "obj": { user: { name: "alice", age: 50 } },
  "none": { host: { name: "h1" } },
  "mixed": { user: [{ name: "alice" }, "scalar", [{ name: "zed" }], { age: 7 }] },
  "nullmember": { user: [{ name: null, age: null }, { name: "dave", age: "33" }] },
  "empty": { user: [] },
  "toplevel": [{ user: { name: "erin", age: 29 } }, { other: 1 }],
  "numkey": { user: { "0": { name: "objkey" } } },
  "dns": { dns: { answers: [{ data: "1.1.1.1", rr: [{ v: "x" }] }, { data: "2.2.2.2", rr: [{ v: "y" }, { v: "z" }] }] } },
  "users-of-users": { user: [{ name: "frank", peers: [{ name: "gina" }, { name: "hal" }] }, { name: "ivy", peers: { name: "jo" } }] },
};
const idOf = (k: string) => `${TENANT}-${k}`;
const keyOf = (id: string) => id.slice(TENANT.length + 1);
const set = (xs: string[]) => [...xs].sort().join(",");

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "q12 gate", `${TENANT}@example.test`]);
  for (const [k, doc] of Object.entries(DOCS)) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, normalized_payload)
       VALUES ($1,$2,$3,'q12-gate','info','c',$4,$5::jsonb)`, [idOf(k), TENANT, new Date(Date.now() - 60_000), `q12 ${k}`, JSON.stringify(doc)]);
  }

  const sqlIds = async (f: any): Promise<string> => {
    const rows = await db.select({ id: securityLogs.id }).from(securityLogs).where(and(eq(securityLogs.tenantId, TENANT), _buildConditionForTests(f)));
    return set(rows.map((r: any) => keyOf(r.id)));
  };
  const memIds = (f: any): string => set(Object.entries(DOCS).filter(([, d]) => documentFilterMatches(d, f)).map(([k]) => k));

  console.log("\n── headline cells: exact event sets on PostgreSQL ──");
  const EXPECT: Array<[string, any, string[]]> = [
    ["np.user.name = bob (second member)", { field: "np.user.name", operator: "=", value: "bob" }, ["arr2"]],
    ["np.user.name = alice", { field: "np.user.name", operator: "=", value: "alice" }, ["arr2", "obj", "mixed"]],
    ["np.user.name = erin (document itself an array)", { field: "np.user.name", operator: "=", value: "erin" }, ["toplevel"]],
    ["np.user.age > 30 (any member)", { field: "np.user.age", operator: ">", value: "30" }, ["arr2", "arr1", "obj", "nullmember"]],
    ["np.user.age between 26 and 35", { field: "np.user.age", operator: "between", value: "26", value2: "35" }, ["arr1", "nullmember", "toplevel"]],
    ["np.user.name != alice (no member is alice)", { field: "np.user.name", operator: "!=", value: "alice" }, ["arr1", "none", "nullmember", "empty", "toplevel", "numkey", "dns", "users-of-users"]],
    ["np.user.peers.name = hal (array inside an array member)", { field: "np.user.peers.name", operator: "=", value: "hal" }, []],
    ["np.user.peers.name = jo (object inside an array member)", { field: "np.user.peers.name", operator: "=", value: "jo" }, ["users-of-users"]],
    ["np.dns.answers.data = 2.2.2.2", { field: "np.dns.answers.data", operator: "=", value: "2.2.2.2" }, ["dns"]],
    ["np.dns.answers.1.data = 2.2.2.2 (index)", { field: "np.dns.answers.1.data", operator: "=", value: "2.2.2.2" }, ["dns"]],
    ["np.dns.answers.0.data = 2.2.2.2 (index, other answer)", { field: "np.dns.answers.0.data", operator: "=", value: "2.2.2.2" }, []],
    ["np.user.0.name = objkey (numeric key on an object)", { field: "np.user.0.name", operator: "=", value: "objkey" }, ["numkey"]],
    ["np.user.name = null (a member that is null)", { field: "np.user.name", operator: "=", value: "null" }, ["none", "nullmember", "empty", "numkey", "dns"]],
  ];
  for (const [label, f, want] of EXPECT) {
    const got = await sqlIds(f);
    ok(got === set(want), `${label} → {${got}}  (want {${set(want)}})`);
  }

  console.log("\n── every cell: PostgreSQL = in-memory, event for event ──");
  const PATHS = ["np.user.name", "np.user.age", "np.dns.answers.data", "np.dns.answers.1.data", "np.dns.answers.rr.v", "np.user.0.name", "np.user.peers.name", "np.host.name"];
  const OPS: Array<{ operator: string; value: string; value2?: string }> = [
    { operator: "=", value: "alice" }, { operator: "=", value: "2.2.2.2" }, { operator: "!=", value: "alice" }, { operator: "!=", value: "2.2.2.2" },
    { operator: "contains", value: "li" }, { operator: "not_contains", value: "li" },
    { operator: "starts_with", value: "b" }, { operator: "not_startswith", value: "b" }, { operator: "ends_with", value: "e" },
    { operator: ">", value: "30" }, { operator: "<=", value: "25" }, { operator: ">=", value: "40" }, { operator: "<", value: "8" },
    { operator: "between", value: "26", value2: "35" }, { operator: "not_between", value: "26", value2: "35" },
    { operator: "=", value: "null" }, { operator: "!=", value: "null" }, { operator: "is_null", value: "" }, { operator: "is_not_null", value: "" },
    { operator: "in", value: "alice,dave" }, { operator: "not_in", value: "alice,dave" },
    { operator: "regex", value: "^b" }, { operator: "not_regex", value: "^b" },
    { operator: "or_contains", value: "ar,ra" }, { operator: "not_or_contains", value: "ar,ra" },
  ];
  let cells = 0, agree = 0;
  for (const field of PATHS) {
    for (const o of OPS) {
      const f = { field, ...o };
      const [s, m] = [await sqlIds(f), memIds(f)];
      cells++;
      if (s === m) agree++;
      else ok(false, `${field} ${o.operator} ${o.value}${o.value2 ? ".." + o.value2 : ""}: PostgreSQL {${s}} ≠ in-memory {${m}}`);
    }
  }
  ok(agree === cells, `${agree}/${cells} (path × operator) cells return the same events on both readers`);

  console.log("\n── end to end ──");
  const r: any = await executeExQL("logs source=q12-gate last 1h | where np.user.name = bob", TENANT);
  ok(r.success && set(r.rows.map((x: any) => keyOf(x.id))) === "arr2", `executeExQL \`where np.user.name = bob\` → {${set((r.rows ?? []).map((x: any) => keyOf(x.id)))}}`);
  const r2: any = await executeExQL("logs source=q12-gate last 1h | where np.user.age > 30", TENANT);
  ok(r2.success && set(r2.rows.map((x: any) => keyOf(x.id))) === set(["arr2", "arr1", "obj", "nullmember"]), `executeExQL \`where np.user.age > 30\` → {${set((r2.rows ?? []).map((x: any) => keyOf(x.id)))}}`);
} finally {
  console.log("\n── cleanup ──");
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
}

console.log(`\n=== document array path parity: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open
