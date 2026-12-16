/**
 * AI-assisted ExQL generation + active learning test. Stands up a mock
 * OpenAI-compatible model, seeds a tenant + logs, and exercises:
 *   - validateExQL() (unknown command/field warnings, did-you-mean)
 *   - looksLikeExQL() routing
 *   - generateExQL() NL→ExQL via the grounded LLM
 *   - self-correction (invalid generation → corrected on retry)
 *   - active learning (a successful pair is persisted and reused from cache)
 *
 * Usage: DATABASE_URL=... npx tsx tests/exql-ai.test.ts
 */
import http from "http";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { validateExQL, executeExQL } from "../server/exqlEngine";
import { generateExQL, looksLikeExQL, recordSuccessfulGeneration, ensureExqlLearningTable, listLearnedQueries, deleteLearnedQuery, clearLearnedQueries } from "../server/exqlGenerator";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

const TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// ── Mock OpenAI-compatible model ─────────────────────────────────────────────
// Generation: returns "firewall action=block last 24h" normally; for an NL that
// contains "trigger-correct" it returns an INVALID query first, then (when it
// sees the self-correction turn) a valid one.
async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", c => (b += c)); req.on("end", () => {
      let content = "firewall action=block last 24h";
      try {
        const body = JSON.parse(b);
        const msgs = body.messages ?? [];
        const isCorrection = msgs.length >= 4 || msgs.some((m: any) => /was invalid/i.test(m.content || ""));
        const nl = (msgs.find((m: any) => m.role === "user")?.content || "").toLowerCase();
        // The corrected answer keeps the marker the question names: the fact check
        // (server/nlFacts.ts) sends back an answer that drops a named identifier.
        if (isCorrection) content = nl.includes("trigger-correct") ? 'auth "trigger-correct" last 24h | where level = error | count by user' : "auth last 24h | where level = error | count by user";
        else if (nl.includes("trigger-correct")) content = "auth | tabel user | where notreal = x"; // invalid
        else if (nl.includes("failed login")) content = "auth last 24h | where level = error | count by user";
      } catch {}
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "cmpl", object: "chat.completion", created: Date.now() / 1000 | 0, model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        usage: { prompt_tokens: 50, completion_tokens: 10, total_tokens: 60 },
      }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  AI_PORT = (srv.address() as any).port;
  return srv;
}

async function seed() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'AI ExQL', 'ai@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM exql_learned_queries WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${TENANT}`).catch(() => {});
  // an enabled local (vllm) model → getFallbackClient uses it; no API key needed
  await db.execute(sql`
    INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${randomUUID()}, ${"mock-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${TENANT})`);
  const now = new Date();
  for (let i = 0; i < 4; i++) {
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, action, category)
      VALUES (${randomUUID()}, ${TENANT}, ${now}, 'firewall', 'warn', 'blocked', 'block', 'network')`);
  }
  for (let i = 0; i < 3; i++) {
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, "user", category)
      VALUES (${randomUUID()}, ${TENANT}, ${now}, 'auth', 'error', 'Failed password', ${"u" + i}, 'authentication')`);
  }
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  const mock = await startMock();
  await ensureExqlLearningTable();
  await seed();

  // 1. validateExQL — unknown command warns + did-you-mean
  let v = validateExQL("firewall | tabel source");
  check(!v.valid && v.unknownCommands.includes("tabel") && /table/.test(v.warnings[0] ?? ""), "validate: unknown cmd 'tabel' → warn 'table'", JSON.stringify(v.warnings));

  // 2. validateExQL — unknown where-field warns
  v = validateExQL("firewall | where notarealfield = x");
  check(!v.valid && v.unknownFields.includes("notarealfield"), "validate: unknown where-field warns", JSON.stringify(v.warnings));

  // 3. validateExQL — valid query is clean
  v = validateExQL("firewall last 24h | count by sourceIp | head 10");
  check(v.valid && v.warnings.length === 0, "validate: valid query → no warnings");

  // 4. looksLikeExQL routing
  check(looksLikeExQL("firewall | count by sourceIp"), "looksLikeExQL: pipe query → true");
  check(looksLikeExQL("port:22 last 24h"), "looksLikeExQL: shortcut+time → true");
  check(!looksLikeExQL("show me blocked firewall traffic"), "looksLikeExQL: natural language → false");

  // 5. generateExQL — NL → valid ExQL via the model
  let g = await generateExQL("show me blocked firewall traffic", TENANT);
  check(!!g && g.origin === "ai" && validateExQL(g.exql).valid, "generate: NL → valid AI ExQL", JSON.stringify(g));
  // and it actually executes with results
  if (g) { const r = await executeExQL(g.exql, TENANT); check(r.success && r.totalCount === 4, "generated ExQL executes → 4 firewall rows", `count=${r.totalCount}`); }

  // 6. self-correction — first generation invalid, corrected on retry
  g = await generateExQL("trigger-correct failed login spike", TENANT);
  check(!!g && g.corrected === true && validateExQL(g.exql).valid, "generate: invalid→self-corrected to valid", JSON.stringify(g));

  // 7. active learning — record a pair, then the same NL hits the learned cache
  await recordSuccessfulGeneration("top failed logins by user", "auth last 24h | where level = error | count by user", 3, TENANT);
  g = await generateExQL("top failed logins by user", TENANT);
  check(!!g && g.origin === "learned-cache" && g.exql.includes("count by user"), "learning: exact NL → learned-cache (no LLM)", JSON.stringify(g));

  // 8. learning persisted in DB
  const cnt: any = await db.execute(sql`SELECT count(*)::int AS n FROM exql_learned_queries WHERE tenant_id = ${TENANT}`);
  check(((cnt.rows?.[0]?.n) ?? 0) >= 1, "learning: pair persisted to exql_learned_queries", `n=${cnt.rows?.[0]?.n}`);

  // 9. management — list the learned pairs
  let list = await listLearnedQueries(TENANT);
  check(list.length >= 1 && list.some(l => l.exql.includes("count by user")) && list[0].uses >= 1,
    "manage: listLearnedQueries returns the pair", JSON.stringify(list.map(l => l.naturalQuery)));

  // 10. management — tenant scoping: a different tenant cannot delete this pair
  const id = list[0].id;
  const wrongTenant = await deleteLearnedQuery(id, "ffffffff-0000-0000-0000-000000000000");
  check(wrongTenant === false, "manage: cross-tenant delete is refused");
  check((await listLearnedQueries(TENANT)).length === list.length, "manage: pair still present after cross-tenant delete");

  // 11. management — delete one pair (tenant-scoped)
  const del = await deleteLearnedQuery(id, TENANT);
  check(del === true && !(await listLearnedQueries(TENANT)).some(l => l.id === id), "manage: deleteLearnedQuery removes the pair");

  // 12. management — clear all for the tenant
  await recordSuccessfulGeneration("dns queries today", "dns last 24h | count by source", 1, TENANT);
  const removed = await clearLearnedQueries(TENANT);
  check(removed >= 1 && (await listLearnedQueries(TENANT)).length === 0, "manage: clearLearnedQueries wipes the tenant store", `removed=${removed}`);

  try { mock.close(); } catch {}
  // A test that creates a tenant owns removing it (B52-TEST-001): a leaked
  // tenant carries a full out-of-box rule library and skews every later test
  // that shares this database.
  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  ExQL-AI: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
