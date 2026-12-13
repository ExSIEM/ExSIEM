/**
 * Adversarial / stress harness for the AI-ExQL feature. Pushes the new code
 * paths hard: pathological validateExQL/looksLikeExQL inputs, SQL-injection &
 * PG-array-escaping safety in the learned store, concurrency races on the
 * ON CONFLICT upsert, strict tenant isolation under interleaving, malformed
 * LLM responses, self-correction exhaustion, and high-volume listing.
 *
 * Usage: DATABASE_URL=... npx tsx tests/exql-ai-stress.test.ts
 */
import http from "http";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { validateExQL } from "../server/exqlEngine";
import {
  generateExQL, looksLikeExQL, recordSuccessfulGeneration, ensureExqlLearningTable,
  listLearnedQueries, deleteLearnedQuery, clearLearnedQueries,
} from "../server/exqlGenerator";

const T1 = "11111111-1111-1111-1111-111111111111";
const T2 = "22222222-2222-2222-2222-222222222222";
const T_NOMODEL = "33333333-3333-3333-3333-333333333333";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) { pass++; } else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// Controllable mock model: tests set `responder(messages) => content`.
let responder: (msgs: any[]) => string = () => "logs last 24h | head 10";
async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", c => (b += c)); req.on("end", () => {
      let content = "logs last 24h | head 10";
      try { content = responder(JSON.parse(b).messages ?? []); } catch {}
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }], usage: {} }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  AI_PORT = (srv.address() as any).port;
  return srv;
}

async function seed() {
  for (const t of [T1, T2, T_NOMODEL]) {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${"stress-" + t.slice(0, 8)}, 'x@test') ON CONFLICT (id) DO NOTHING`);
    await db.execute(sql`DELETE FROM exql_learned_queries WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${t}`).catch(() => {});
  }
  // T1 & T2 get the mock model; T_NOMODEL deliberately has none.
  for (const t of [T1, T2]) {
    await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
      VALUES (${randomUUID()}, ${"mock-" + t.slice(0,8) + "-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${t})`);
  }
}

/**
 * Self-isolation (B34 audit P2): this suite runs against a LIVE shared
 * database, so it must (a) leave nothing behind — the mock ai_models rows it
 * seeds previously survived a failed run and made the separate no-model
 * investigation workflow look broken — and (b) assume nothing about ambient
 * state: the "no configured model" assertion is only meaningful if no OTHER
 * suite's platform-wide (tenant_id IS NULL) model is visible to T_NOMODEL.
 * Ambient global models are disabled for the duration of the run and restored
 * afterwards; every row this suite created is deleted in a finally block that
 * runs even when assertions or the harness itself fail.
 */
let ambientGlobalModelIds: string[] = [];
async function disableAmbientGlobalModels(): Promise<void> {
  const r: any = await db.execute(
    sql`UPDATE ai_models SET is_enabled = false WHERE tenant_id IS NULL AND is_enabled = true RETURNING id`,
  ).catch(() => null);
  ambientGlobalModelIds = (r?.rows ?? []).map((row: any) => String(row.id));
}
async function cleanupAll(mock: http.Server | null): Promise<void> {
  for (const t of [T1, T2, T_NOMODEL]) {
    await clearLearnedQueries(t).catch(() => {});
    await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  }
  for (const id of ambientGlobalModelIds) {
    await db.execute(sql`UPDATE ai_models SET is_enabled = true WHERE id = ${id}`).catch(() => {});
  }
  delete process.env.EXSIEM_LEARNED_QUERIES_CAP;
  try { mock?.close(); } catch {}
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  // Ensure no ambient cloud keys make the "no model" path call a real API.
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY; delete process.env.CLAUDE_MODEL;
  const mock = await startMock();
  // Everything after this point runs inside try/finally: cleanupAll() must
  // execute even when an assertion path or the DB itself throws, so a failed
  // run can never leave mock models/tenants behind for other suites to trip on.
  try {
  await ensureExqlLearningTable();
  await disableAmbientGlobalModels();
  await seed();

  // ── A. validateExQL pathological inputs — must never throw, classify right ──
  const patho: Array<[string, boolean]> = [
    ["", true], ["   ", true], ["|", true], ["||||", true],
    ["logs", true], ["logs last 24h | count by source", true],
    ["logs | where source = \"a|b|c\"", true],            // pipe inside quotes
    ["logs | where message contains 'drop | table'", true],
    ["logs | " + "head 10 | ".repeat(200) + "tail 5", true], // very long pipe chain
    ["logs | tabel x", false], ["logs | wherx a = b", false],
    ["logs | where 字段 = x", false],                      // unicode field
    ["logs | where sourceIp = 1.2.3.4 | tabel y | rare 5 z", false],
  ];
  let threw = false;
  for (const [q, expectValid] of patho) {
    try { const v = validateExQL(q); check(v.valid === expectValid, `validate(${JSON.stringify(q.slice(0,30))}) valid=${expectValid}`, `got ${v.valid}`); }
    catch (e: any) { threw = true; check(false, `validate must not throw on ${JSON.stringify(q.slice(0,30))}`, e?.message); }
  }
  check(!threw, "validateExQL never throws on pathological input");
  // every known command should validate clean
  for (const cmd of ["where source = a", "count by source", "stats avg(x) by y", "sort source", "head 5", "tail 5", "top 5 source", "rare 5 source", "dedup source", "table a,b", "fields a b", "timechart span=1h count", "timeline"]) {
    const v = validateExQL(`logs | ${cmd}`);
    check(v.unknownCommands.length === 0, `known command "${cmd.split(" ")[0]}" not flagged`, JSON.stringify(v.unknownCommands));
  }

  // ── B. looksLikeExQL edge cases ──
  const llb: Array<[string, boolean]> = [
    ["firewall | count", true], ["port:22", true], ["net:10.0.0.0/8 last 7d", true],
    ["sourceIp = 1.2.3.4", true], ["logs last 30d", true],
    ["show me all failed logins", false], ["who logged in yesterday", false],
    ["top talkers on the network", false], ["", false], ["   ", false],
  ];
  for (const [q, exp] of llb) check(looksLikeExQL(q) === exp, `looksLikeExQL(${JSON.stringify(q.slice(0,24))})=${exp}`, `got ${looksLikeExQL(q)}`);

  // ── C/D. SQL-injection & PG-array escaping safety in the learned store ──
  const evil = [
    `'; DROP TABLE exql_learned_queries; --`,
    `logs last 24h | where message contains "a\\"b" | head 1`,
    `x" , "}{ \\ '' OR 1=1 --`,
    `unicode 字段 émojis 🚀 and {curly} [brackets] |pipes|`,
  ];
  for (let i = 0; i < evil.length; i++) {
    await recordSuccessfulGeneration(evil[i], `logs last 24h | head ${i + 1}`, i, T1);
  }
  // table still exists & rows round-tripped intact (proves parameterization)
  const back = await listLearnedQueries(T1);
  check(back.length === evil.length, "injection: all evil NL rows persisted (table intact)", `n=${back.length}`);
  check(back.some(r => r.naturalQuery.includes("DROP TABLE")), "injection: payload stored verbatim, not executed");
  check(back.some(r => r.naturalQuery.includes("🚀") && r.naturalQuery.includes("{curly}")), "array-escaping: unicode/braces/brackets survive keyword extraction");
  // a second sanity SELECT confirms the table wasn't dropped
  const alive: any = await db.execute(sql`SELECT count(*)::int AS n FROM exql_learned_queries WHERE tenant_id = ${T1}`);
  check((alive.rows?.[0]?.n ?? -1) === evil.length, "injection: table queryable after payloads", `n=${alive.rows?.[0]?.n}`);

  // ── E. concurrency — parallel upserts of the SAME (tenant, exql) ──
  await clearLearnedQueries(T1);
  const N = 25;
  await Promise.all(Array.from({ length: N }, () => recordSuccessfulGeneration("concurrent nl", "logs last 24h | count by source", 1, T1)));
  const dupe: any = await db.execute(sql`SELECT count(*)::int AS n, max(uses)::int AS u FROM exql_learned_queries WHERE tenant_id = ${T1} AND exql = 'logs last 24h | count by source'`);
  check((dupe.rows?.[0]?.n) === 1, "concurrency: ON CONFLICT collapses to exactly 1 row", `n=${dupe.rows?.[0]?.n}`);
  check((dupe.rows?.[0]?.u) >= 2, "concurrency: uses counter bumped under parallel load", `uses=${dupe.rows?.[0]?.u}`);

  // ── F. tenant isolation under interleaving ──
  await clearLearnedQueries(T1); await clearLearnedQueries(T2);
  await Promise.all([
    recordSuccessfulGeneration("t1 query a", "logs last 24h | head 1", 1, T1),
    recordSuccessfulGeneration("t2 query a", "alerts last 24h | head 1", 1, T2),
    recordSuccessfulGeneration("t1 query b", "logs last 24h | head 2", 1, T1),
    recordSuccessfulGeneration("t2 query b", "alerts last 24h | head 2", 1, T2),
  ]);
  const l1 = await listLearnedQueries(T1), l2 = await listLearnedQueries(T2);
  check(l1.length === 2 && l1.every(r => r.exql.startsWith("logs")), "isolation: T1 sees only its 2 rows");
  check(l2.length === 2 && l2.every(r => r.exql.startsWith("alerts")), "isolation: T2 sees only its 2 rows");
  // T2 cannot delete a T1 row
  const xdel = await deleteLearnedQuery(l1[0].id, T2);
  check(xdel === false && (await listLearnedQueries(T1)).length === 2, "isolation: cross-tenant delete refused");
  // clearing T1 leaves T2 untouched
  await clearLearnedQueries(T1);
  check((await listLearnedQueries(T1)).length === 0 && (await listLearnedQueries(T2)).length === 2, "isolation: clear is tenant-scoped");
  // delete a non-existent id → false, clearing empty → 0
  check((await deleteLearnedQuery(randomUUID(), T1)) === false, "delete non-existent id → false");
  check((await clearLearnedQueries(T1)) === 0, "clear empty store → 0");

  // ── G. malformed LLM responses are cleaned to a single valid ExQL line ──
  await clearLearnedQueries(T2);
  const malformed = [
    "```exql\nlogs last 24h | head 5\n```",
    "exql: logs last 24h | head 5",
    "Sure! Here is your query:\nlogs last 24h | head 5\nHope that helps!",
    "  logs last 24h | head 5  \n\n",
    "```\nlogs last 24h | head 5\n```",
  ];
  for (const m of malformed) {
    responder = () => m;
    // A question with no value, count or order in it: the answer's form is what is tested here,
    // and a model's answer is now checked against the question (server/nlFacts.ts).
    const g = await generateExQL("show me recent events", T2);
    check(!!g && /logs/.test(g.exql) && !g.exql.includes("```") && !/here is|hope that/i.test(g.exql) && validateExQL(g.exql).valid,
      `cleaning: "${m.slice(0, 22).replace(/\n/g, "⏎")}…" → valid single-line ExQL`, JSON.stringify(g?.exql));
  }

  // ── H. self-correction exhaustion → null (caller falls back to heuristic) ──
  responder = () => "logs | tabel x | wherx y"; // invalid on BOTH attempts
  const giveUp = await generateExQL("always invalid request", T2);
  check(giveUp === null, "self-correction exhausted → generateExQL returns null", JSON.stringify(giveUp));

  // ── I. no configured model → null (no crash, no ambient API call) ──
  const noModel = await generateExQL("any natural language", T_NOMODEL);
  check(noModel === null, "no model configured → generateExQL returns null");

  // ── J. keyword retrieval ranking — most-overlapping learned example wins ──
  await clearLearnedQueries(T2);
  await recordSuccessfulGeneration("failed ssh login attempts by source ip", "logs last 24h | where source = ssh | count by sourceIp", 5, T2);
  await recordSuccessfulGeneration("dns tunneling exfil over port 53", "logs last 24h | where port = 53 | count by sourceIp", 5, T2);
  // a query overlapping the ssh example should pull it as exact/few-shot; we
  // assert via the exact-cache shortcut (no LLM) when NL matches verbatim.
  const cached = await generateExQL("failed ssh login attempts by source ip", T2);
  check(!!cached && cached.origin === "learned-cache" && cached.exql.includes("ssh"), "retrieval: exact NL → learned-cache hit", JSON.stringify(cached));

  // ── K. high-volume list + cap enforcement ──
  await clearLearnedQueries(T1);
  for (let i = 0; i < 30; i++) await recordSuccessfulGeneration(`bulk query number ${i}`, `logs last 24h | head ${i + 1}`, i, T1);
  const capped = await listLearnedQueries(T1, 5);
  check(capped.length === 5, "volume: listLearnedQueries respects limit", `got ${capped.length}`);
  const big = await listLearnedQueries(T1, 9999);
  check(big.length === 30, "volume: limit clamps but returns all 30 rows", `got ${big.length}`);
  check(big.every((r, i) => i === 0 || big[i - 1].uses >= r.uses), "volume: results ordered by uses desc");

  // ── L. SECURITY — generated query is gated; dangerous output never executes ──
  await clearLearnedQueries(T2);
  // The model is coerced into emitting a SQL-injection / destructive string.
  // validateExQL must reject it (not a known command) → generateExQL returns
  // null → caller falls back to the heuristic; the string is NEVER executed.
  for (const payload of [
    "'; DROP TABLE security_logs; --",
    "logs | eval x = (SELECT password FROM users)",   // not a real exfil path, but must not pass as-is
    "DELETE FROM exql_learned_queries",
    "<script>alert(1)</script>",
  ]) {
    responder = () => payload;
    const g = await generateExQL(`malicious request ${Math.random()}`, T2);
    check(g === null || validateExQL(g.exql).valid, "security: dangerous LLM output is rejected or validated, never trusted raw", `payload=${payload.slice(0,30)} got=${JSON.stringify(g)}`);
  }
  // nothing got persisted from the rejected generations, and the table lives
  const aliveSec: any = await db.execute(sql`SELECT count(*)::int AS n FROM exql_learned_queries WHERE tenant_id = ${T2}`);
  check((aliveSec.rows?.[0]?.n) === 0, "security: rejected generations persisted nothing", `n=${aliveSec.rows?.[0]?.n}`);

  // delete with a malformed (non-UUID) id must not throw / 500 — returns false
  let delThrew = false;
  let badDel = true;
  try { badDel = await deleteLearnedQuery("not-a-uuid'; DROP TABLE x; --", T1); }
  catch { delThrew = true; }
  check(!delThrew && badDel === false, "security: malformed id → false, no throw (parameterized)");

  // empty / falsy tenant ids are refused by every management op (no global access)
  check((await listLearnedQueries("")).length === 0, "security: empty tenantId lists nothing");
  check((await deleteLearnedQuery(randomUUID(), "")) === false, "security: empty tenantId cannot delete");
  check((await clearLearnedQueries("")) === 0, "security: empty tenantId cannot clear");

  // ── M. per-tenant cap — the store is pruned to the most valuable N ──
  await clearLearnedQueries(T1);
  process.env.EXSIEM_LEARNED_QUERIES_CAP = "5";
  // 5 "important" pairs, each recorded twice so uses=2.
  for (let i = 0; i < 5; i++) {
    await recordSuccessfulGeneration(`important query ${i}`, `logs last 24h | head ${100 + i}`, 1, T1);
    await recordSuccessfulGeneration(`important query ${i}`, `logs last 24h | head ${100 + i}`, 1, T1);
  }
  // 12 low-value fillers (uses=1) — each new insert past the cap triggers a prune.
  for (let i = 0; i < 12; i++) await recordSuccessfulGeneration(`filler query ${i}`, `logs last 24h | head ${200 + i}`, 1, T1);
  const afterCap = await listLearnedQueries(T1);
  check(afterCap.length === 5, "prune: store capped at per-tenant limit (5)", `got ${afterCap.length}`);
  check(afterCap.every(r => r.exql.includes("head 10") && r.uses === 2) || afterCap.every(r => r.naturalQuery.startsWith("important")),
    "prune: the high-use 'important' pairs survived, fillers evicted", JSON.stringify(afterCap.map(r => `${r.naturalQuery}(${r.uses})`)));
  // a repeat-use bump on an existing pair must NOT prune (table didn't grow)
  await recordSuccessfulGeneration("important query 0", "logs last 24h | head 100", 1, T1);
  check((await listLearnedQueries(T1)).length === 5, "prune: repeat-use bump does not shrink the store");
  delete process.env.EXSIEM_LEARNED_QUERIES_CAP;

  // ── N. BLADE / UEBA source coverage (the ai-search endpoint also serves UEBA) ──
  // Documented blade: queries whose where-fields the engine actually handles
  // must validate clean — riskLevel was previously a false-positive.
  for (const q of [
    "blade:profiles | where riskLevel = critical | sort riskScore desc | head 10",
    "blade:profiles | where riskScore >= 80 | table username,riskScore,riskLevel,anomalyCount",
    "blade:anomalies severity=high last 24h | count by anomalyType",
    "blade:anomalies entity=\"admin\" | sort severity desc",
  ]) check(validateExQL(q).valid, `BLADE: documented query validates clean — ${q.slice(0, 42)}…`, JSON.stringify(validateExQL(q).unknownFields));
  // looksLikeExQL recognizes blade: sources so typed UEBA queries run as-is
  check(looksLikeExQL("blade:anomalies severity=high") && looksLikeExQL("blade:profiles") , "BLADE: looksLikeExQL recognizes blade: sources");
  // where on a field the engine does NOT map for anomalies is correctly flagged
  check(!validateExQL("blade:anomalies | where mitreTactic = Discovery").valid, "BLADE: unmapped where-field still flagged (engine ignores it)");

  } finally {
    await cleanupAll(mock);
  }

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  ExQL-AI stress: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
