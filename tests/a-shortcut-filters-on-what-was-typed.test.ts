/** ExSIEM — release regression test. */
/**
 * A shortcut filters on the value that was typed — any value, quoted or not.
 *
 * Found 2026-12-27 by searching seeded values:
 *
 *   - `action:login_success` returned EVERY event. The shortcut only read a
 *     fixed list of verbs; any other value was stripped from the query unread,
 *     and a search with its only filter removed is a search for everything.
 *     48 events came back where 6 had that action — with no warning.
 *   - `user:"alice"`, `user:"bob smith"`, `category:"my category"`,
 *     `hostname:"web 01"`, `level:"info"`, `app:"web 01"` each returned 0: the
 *     quote was read as part of the value, and a space ended it.
 *   - `where message = "null"` tested for a missing message, not the word.
 *   - `where user = ""` compared the user with two quote characters.
 *
 *   DATABASE_URL=… npx tsx tests/a-shortcut-filters-on-what-was-typed.test.ts
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { requireLiveDb } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
delete process.env.CLICKHOUSE_URL;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { encodeQuotedShortcutValues: enc, decodeShortcutValues: dec } = await import("../server/exqlShortcutValues");
const { parseOperatorLeaf } = await import("../server/exqlBoolean");

console.log("\n1. The rewrite (no database)");
{
  ok(enc(`logs user:"alice" last 24h`) === "logs user:alice last 24h", "quotes around a one-word value are dropped");
  const two = enc(`user:"bob smith" level:"info"`);
  ok(!/"/.test(two) && !/user:bob smith/.test(two) && two.split(" ").length === 2, "a two-word value becomes one token");
  ok((dec({ filters: [{ field: "user", operator: "=", value: two.split(" ")[0].slice(5) }] }) as any).filters[0].value === "bob smith", "…and is the two words again in the parsed filter");
  ok(enc(`logs | where user = "bob smith"`) === `logs | where user = "bob smith"`, "nothing after the first pipe is touched");
  ok(enc(`source:"Edge Src 2"`) === `source:"Edge Src 2"`, "a shortcut that reads its own quotes is left alone");
  ok(enc(`user:"" x`) === `user:"" x` && enc(`user:"a(b)"`) === `user:"a(b)"`, "an empty value, or one with parentheses, is left for the parser to judge");
  ok(enc("logs last 24h user:alice") === "logs last 24h user:alice", "a query with no quoted shortcut is returned as it came");
  const n = parseOperatorLeaf(`message = "null"`) as any, bare = parseOperatorLeaf(`message = null`) as any;
  ok(n.value === "null" && n.quoted === true && !bare.quoted, "\"null\" in quotes is marked as text; bare null is not");
  const e = parseOperatorLeaf(`user = ""`) as any;
  ok(e.value === "" && e.quoted === true && !e.fieldRef, "\"\" is the empty text");
  ok(!(parseOperatorLeaf(`user = "alice"`) as any).quoted, "an ordinary quoted value carries no mark — the parsed shape is unchanged");
  const src = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");
  ok(/\.matchAll\(\/\\baction:\(\[\^\\s\(\)\|\]\+\)\/gi\)\]/.test(src) && !/\\baction:\(block\(\?:ed\)\?\|allow/.test(src), "the action shortcut reads any value, not a list of verbs");
  ok(/decodeShortcutValues\(_parseExQLRaw\(encodeQuotedShortcutValues\(rawQuery\)\)\)/.test(src), "every parse goes through the rewrite");
}

if (!requireLiveDb("the shortcut exercise")) {
  console.log(`\na-shortcut-filters-on-what-was-typed: ${passed} passed, ${failed} failed (database half skipped)`);
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const T = `shortcut-${randomUUID().slice(0, 8)}`, now = Date.now();
const A = ["login_success", "login_failed", "custom_thing", "allow", "deny", "login failed", "file_write", "session_open"];
const U = ["alice", "bob smith", "carol", null, ""], C = ["authentication", "my category", "web"], M = ["null", "NULL", "plain message"];
type R = { id: string; action: string; user: string | null; cat: string; msg: string };
const rows: R[] = Array.from({ length: 120 }, (_, i) => ({ id: `${T}-${String(i).padStart(3, "0")}`, action: A[i % 8], user: U[i % 5], cat: C[i % 3], msg: M[i % 3] }));
try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [T, "shortcut gate", `${T}@example.test`]);
  for (let i = 0; i < rows.length; i++) { const r = rows[i]; await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", action) VALUES ($1,$2,$3,'web 01','info',$4,$5,$6,$7)`,
    [r.id, T, new Date(now - (i + 1) * 60_000).toISOString(), r.cat, r.msg, r.user, r.action]); }
  const { executeExQL } = await import("../server/exqlEngine");
  const check = async (q: string, pred: (r: R) => boolean, note: string) => {
    const r: any = await executeExQL(`logs last 24h ${q}`, T);
    const want = rows.filter(pred).map((x) => x.id).sort().join(), got = r.success ? r.rows.map((x: any) => x.id).sort().join() : `ERR ${r.error}`;
    ok(got === want, `${q}  — ${note}  [${r.success ? r.totalCount : "error"} / ${rows.filter(pred).length}]`);
  };

  console.log("\n2. action: with any value");
  await check("action:login_success", (r) => r.action === "login_success", "it returned all 120");
  await check("action:custom_thing", (r) => r.action === "custom_thing", "a value no list knows");
  await check("action:file_write", (r) => r.action === "file_write", "another");
  await check(`action:"login failed"`, (r) => r.action === "login failed", "a quoted value with a space");
  await check("NOT action:custom_thing", (r) => r.action !== "custom_thing", "negated, it excludes — it excluded nothing");
  await check("action:login_success,session_open", (r) => r.action === "login_success" || r.action === "session_open", "a comma list");
  await check("action:login_success OR action:deny", (r) => r.action === "login_success" || r.action === "deny", "OR of two");
  await check("action:allowed", (r) => r.action === "allow", "the verb forms still normalise (allowed → allow)");
  await check("action:denied category:web", (r) => r.action === "deny" && r.cat === "web", "…and combine with other shortcuts");
  await check("action:nosuch_action", () => false, "a value nothing has is zero, not everything");

  console.log("\n3. Quoted shortcut values");
  await check(`user:"alice"`, (r) => r.user === "alice", "one word in quotes");
  await check(`user:"bob smith"`, (r) => r.user === "bob smith", "two words in quotes");
  await check(`NOT user:"bob smith"`, (r) => r.user !== "bob smith" , "negated");
  await check(`category:"my category"`, (r) => r.cat === "my category", "a category with a space");
  await check(`level:"info"`, () => true, "a quoted level");
  await check(`hostname:"web 01"`, () => true, "a quoted host name");
  await check(`user:"alice" action:"login failed"`, (r) => r.user === "alice" && r.action === "login failed", "two quoted shortcuts together");
  await check("user:alice", (r) => r.user === "alice", "and the unquoted form is unchanged");

  console.log("\n4. The word null, and the empty text");
  await check(`| where message = "null"`, (r) => r.msg === "null", "the four letters, not a null test — it found 0");
  await check(`| where message = "NULL"`, (r) => r.msg === "NULL", "in capitals too");
  await check(`| where message != "null"`, (r) => r.msg !== "null", "and negated");
  await check(`| where user = null`, (r) => r.user === null, "bare null is still the null test");
  await check(`| where user = ""`, (r) => r.user === "", "\"\" is the empty user — it found 0");
  await check(`| where user is null`, (r) => r.user === null, "is null");
} finally {
  await purgeTenant(pool as any, T).catch(() => undefined);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [T]).catch(() => undefined);
  await pool.end();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-shortcut-filters-on-what-was-typed: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
