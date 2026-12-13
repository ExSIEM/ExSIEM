/** ExSIEM — release regression test. */
/**
 * Ask AI with a stand-in model: 224 hand-written answers replayed through the
 * real model path (generateExQL → syntax check → meaning check → one
 * correction turn), 2026-12-13.
 *
 * The answers (tests/fixtures/nl-replayed-model-answers.ts) are written the
 * way a capable model writes them — other spellings, orders and pipe forms
 * than the built-in draft — and each reads its question right. So:
 *
 *   1. none of the right ones may be rejected or sent back for correction
 *      (a check that second-guesses a right answer throws away the model);
 *   2. what runs — the model's answer, or the built-in after a rejection —
 *      reads the question right, for all 224;
 *   3. the one answer the engine refuses is fixed on the correction turn.
 *
 * The answers are NOT from a live model, and their author saw the expected
 * readings: this is an upper bound, not a model's score. See the fixture.
 *
 * Writing them found: `logs <family> <filter>` dropped the family (so
 * `logs auth host:dc01` searched every event on dc01), and the checker
 * rejected 4 right answers — an activity's own OR phrases demanded one by one
 * ("new user", "added to", "cleared"), and `ip:X`'s source-or-destination OR
 * of one address read as a two-item list ("alerts about 10.0.0.12").
 *
 * The model is an OpenAI-compatible mock. Needs DATABASE_URL.
 * Run: npx tsx tests/nl-ai-replayed-model-answers.test.ts
 */
import http from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the replayed model answers")) process.exit(0);
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string, detail: string[] = []): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); for (const d of detail.slice(0, 25)) console.log(`      ${d}`); }
}

const TENANT = `nl-ai-replay-${randomUUID().slice(0, 8)}`;

async function main(): Promise<void> {
  const { REPLAYED_QUESTIONS, replayedAnswer } = await import("./fixtures/nl-replayed-model-answers");
  const { CASES, CASES_2, CASES_3, CASES_4, FOUND_BY_MODEL_CHECKS, scoreTranslation } = await import("./fixtures/nl-corpus");
  const E = await import("../server/exqlEngine");
  const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
  const corpus = [...CASES, ...CASES_2, ...CASES_3, ...CASES_4, ...FOUND_BY_MODEL_CHECKS];

  const calls = new Map<string, number>();
  const server = http.createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      let content = "logs last 24h";
      try {
        const msgs = (JSON.parse(b).messages ?? []) as Array<{ role: string; content: string }>;
        const users = msgs.filter((m) => m.role === "user").map((m) => m.content);
        const question = (users[0] ?? "").split("\n")[0].trim();
        calls.set(question, (calls.get(question) ?? 0) + 1);
        content = replayedAnswer(question, users.length > 1) ?? content;
      } catch { /* default answer */ }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "cmpl", object: "chat.completion", created: Math.floor(Date.now() / 1000), model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        usage: { prompt_tokens: 50, completion_tokens: 10, total_tokens: 60 },
      }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as { port: number }).port;

  const pg = (await import("pg")).default;
  const { purgeTenant } = await import("./_tenant-cleanup");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  const { generateExQL } = await import("../server/exqlGenerator");

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "replayed model answers", `${TENANT}@example.test`]);
    await pool.query(`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id) VALUES ($1,$2,'Mock','vllm',$3,true,1,$4)`,
      [randomUUID(), `mock-${randomUUID().slice(0, 8)}`, `http://127.0.0.1:${port}/v1`, TENANT]);

    console.log("\n=== 0. one stand-in answer per corpus phrasing ===");
    const qs = corpus.map(([q]) => q);
    ok(qs.length === REPLAYED_QUESTIONS.length && qs.every((q) => replayedAnswer(q) !== null),
      `the fixture answers all ${qs.length} phrasings, and only those`, qs.filter((q) => replayedAnswer(q) === null).map((q) => `no answer: ${q}`));

    const falseRejections: string[] = [], wrongRuns: string[] = [], notCorrected: string[] = [], unasked: string[] = [];
    let asGiven = 0, corrected = 0, rejected = 0, firstWrong = 0;
    for (const [q, want] of corpus) {
      const first = replayedAnswer(q)!;
      const firstRight = scoreTranslation(first, want as any, E as any).length === 0;
      if (!firstRight) firstWrong++;
      const diag: { fallbackReason?: string; problems?: string[] } = {};
      const r = await generateExQL(q, TENANT, null, diag as any, { timeRange: "24h" });
      if (!calls.get(q)) unasked.push(q);
      const ran = r?.exql ?? translateNaturalLanguageToExQL(q, { timeRange: "24h" });
      if (!r) rejected++; else if (r.corrected) corrected++; else asGiven++;
      if (firstRight && !(r && r.exql === first && !r.corrected)) {
        falseRejections.push(`${q} → ${first}  ⇒  ${r ? `corrected to ${r.exql}` : `rejected: ${(diag.problems ?? [diag.fallbackReason]).join(" ")}`}`);
      }
      if (!firstRight && !(r && r.corrected)) notCorrected.push(`${q} → ${first} (${r ? "used as given" : "rejected"})`);
      const why = scoreTranslation(ran, want as any, E as any);
      if (why.length) wrongRuns.push(`${q}: ${why.join(" ; ")}`);
    }

    console.log(`\n  ${corpus.length} questions: ${asGiven} answers used as given, ${corrected} corrected, ${rejected} rejected (${firstWrong} first answers wrong on purpose)`);
    console.log("\n=== 1. a right answer is never second-guessed ===");
    ok(unasked.length === 0, "the model is asked every question", unasked);
    ok(falseRejections.length === 0, `no right answer is rejected or sent back (${falseRejections.length} were)`, falseRejections);
    console.log("\n=== 2. what runs reads the question right ===");
    ok(wrongRuns.length === 0, `all ${corpus.length} queries that run score correct (${wrongRuns.length} do not)`, wrongRuns);
    console.log("\n=== 3. an answer the engine refuses is fixed on the correction turn ===");
    ok(firstWrong >= 1 && notCorrected.length === 0, `each wrong first answer went through the correction turn (${firstWrong} wrong, ${notCorrected.length} not corrected)`, notCorrected);

    console.log("\n=== 4. a family word after `logs` is kept, whatever follows it ===");
    for (const [q, family, other] of [
      ["logs auth host:dc01 last 24h", "_virtual_auth", "_hostname"],
      ["logs firewall action=deny last 24h", "_virtual_firewall", "action"],
      ["logs failed user:bob last 24h", "_virtual_failed", "user"],
      ["logs dns NOT ip:8.8.8.8 last 24h", "_virtual_dns", null],
    ] as const) {
      const fs = ((E.parseExQLQuery(q) as any).filters ?? []) as Array<{ field: string }>;
      const all = [...fs, ...(((E.parseExQLQuery(q) as any).pipes ?? []) as any[]).flatMap((x) => (x.args?.orGroups ?? []).flat())];
      ok(fs.some((f) => f.field === family) && (!other || all.some((f: any) => f.field === other)), `${q} keeps ${family} (${fs.map((f) => f.field).join(", ")})`);
    }
    const plain = (E.parseExQLQuery("logs hostname:srv-db-01 last 24h") as any).filters as Array<{ field: string }>;
    ok(plain.length === 1 && plain[0].field === "_hostname", "a field filter after `logs` is not taken for a family");
  } finally {
    await pool.query(`DELETE FROM exql_learned_queries WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
    await pool.query(`DELETE FROM ai_models WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.end().catch(() => undefined);
    server.close();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
