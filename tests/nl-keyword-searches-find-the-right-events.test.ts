/** ExSIEM — release regression test. */
/**
 * Plain-English keyword searches find the right events — by the built-in
 * reader and through Ask AI — run against a real database, 2026-12-16.
 *
 * Asked for: "Fix a ton more key word searches via AI. I need this solid for
 * training purposes and for making sure exql actually works with AI."
 *
 * Each case in tests/fixtures/nl-keyword-round.ts seeds one event the search
 * must find and decoys it must not; a decoy differs from the target by one
 * thing the question asks for. Every search runs through performAiLogSearch,
 * the route's own path:
 *
 *   1. with no model: the built-in reader. Before this change it dropped every
 *      word no rule claimed once any rule matched ("powershell downloadstring"
 *      → every PowerShell event), ORed a sentence's words when none did
 *      ("find user agent python-requests" → any event containing "user"), read
 *      "search for invoice.pdf" as a user and "related to log4shell" as a host,
 *      took "error code 0xc000006a" for every error, "0.0.0.0/0" for every
 *      address, and broke command lines apart ("sekurlsa::logonpasswords" → the
 *      auth family; "certutil -urlcache" → certutil).
 *   2. with a model (an OpenAI-compatible mock answering with the case's
 *      hand-written answer): the model's query must pass the checks, run as
 *      the model wrote it, and find the same events. With the old reader's
 *      draft, 10 of these right answers were rejected: the checks demanded
 *      the draft's filler ("messages", "lookups") and its misread level.
 *   3. the model is shown the verified examples closest to its question
 *      (server/nlVerifiedExamples.ts), and that list is current.
 *
 * Needs DATABASE_URL. Run: npx tsx tests/nl-keyword-searches-find-the-right-events.test.ts
 */
import http from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the keyword searches")) process.exit(0);
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string, detail: string[] = []): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); for (const d of detail.slice(0, 40)) console.log(`      ${d}`); }
}

const RUN = randomUUID().slice(0, 8);
const T_BUILTIN = `nl-kw-b-${RUN}`;
const T_AI = `nl-kw-a-${RUN}`;

async function main(): Promise<void> {
  const { KEYWORD_CASES } = await import("./fixtures/nl-keyword-round");
  const byQuestion = new Map(KEYWORD_CASES.map((c) => [c.q, c]));
  const calls = new Map<string, number>();
  const systemFor = new Map<string, string>();
  const server = http.createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      let content = "logs last 24h";
      try {
        const msgs = (JSON.parse(b).messages ?? []) as Array<{ role: string; content: string }>;
        const question = (msgs.find((m) => m.role === "user")?.content ?? "").split("\n")[0].trim();
        calls.set(question, (calls.get(question) ?? 0) + 1);
        systemFor.set(question, msgs.find((m) => m.role === "system")?.content ?? "");
        content = byQuestion.get(question)?.model ?? content;
      } catch { /* default answer */ }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: "c", object: "chat.completion", created: 0, model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as { port: number }).port;

  const pg = (await import("pg")).default;
  const { purgeTenant } = await import("./_tenant-cleanup");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  const { performAiLogSearch } = await import("../server/routes");

  /** Seed every case's events into a tenant; returns case index → [target id, decoy ids]. */
  async function seed(tenant: string): Promise<Array<[string, string[]]>> {
    const now = Date.now();
    const yesterdayNoon = (() => { const d = new Date(); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - 1, 12); })();
    const out: Array<[string, string[]]> = [];
    for (const c of KEYWORD_CASES) {
      const ids: string[] = [];
      for (const e of [c.target, ...c.decoys]) {
        const id = randomUUID();
        const ts = new Date(e.hoursAgo === -1 ? yesterdayNoon : now - (e.hoursAgo ?? 0.2) * 3_600_000);
        await pool.query(
          `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", source_ip, normalized_payload)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [id, tenant, ts, e.source ?? "app", e.level ?? "info", e.category ?? "application", e.message, e.user ?? null, e.sourceIp ?? null,
            e.host || e.normalized ? JSON.stringify({ ...(e.normalized ?? {}), ...(e.host ? { host: { name: e.host } } : {}) }) : null]);
        ids.push(id);
      }
      out.push([ids[0], ids.slice(1)]);
    }
    return out;
  }

  try {
    for (const [t, label] of [[T_BUILTIN, "built-in"], [T_AI, "model"]] as const) {
      await purgeTenant(pool as any, t).catch(() => undefined);
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `keyword searches (${label})`, `${t}@example.test`]);
    }
    await pool.query(`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id) VALUES ($1,$2,'Mock','vllm',$3,true,1,$4)`,
      [randomUUID(), `mock-${RUN}`, `http://127.0.0.1:${port}/v1`, T_AI]);
    const idsB = await seed(T_BUILTIN);
    const idsA = await seed(T_AI);

    const run = async (tenant: string, ids: Array<[string, string[]]>) => {
      const wrong: string[] = [], origins = new Map<string, number>();
      for (let i = 0; i < KEYWORD_CASES.length; i++) {
        const c = KEYWORD_CASES[i];
        const [target, decoys] = ids[i];
        let res: any;
        try { res = await performAiLogSearch(c.q, { tenantId: tenant, timeRange: "24h" }); }
        catch (e) { wrong.push(`${c.q}: refused — ${(e as Error).message.slice(0, 120)}`); continue; }
        origins.set(res.queryOrigin, (origins.get(res.queryOrigin) ?? 0) + 1);
        // Rows served by the zero-result fallback are not the query's: it found nothing.
        const got = new Set(res.hotStoreFallback ? [] : ((res.logs ?? res.results ?? []) as any[]).map((l) => String(l.id)));
        const why = [!got.has(target) ? `missed the target${res.hotStoreFallback ? " (the query found nothing; fallback rows served)" : ""}` : "", ...decoys.filter((d) => got.has(d)).map(() => "returned a decoy")].filter(Boolean);
        if (why.length) wrong.push(`${c.q} → ${res.exqlQuery} [${res.queryOrigin}${res.aiFallbackReason ? `, ${res.aiFallbackReason}: ${(res.aiRejectedBecause ?? []).join(" ")}` : ""}]: ${Array.from(new Set(why)).join(", ")}`);
      }
      return { wrong, origins };
    };

    console.log(`\n=== 1. the built-in reader, no model: ${KEYWORD_CASES.length} searches ===`);
    const b = await run(T_BUILTIN, idsB);
    ok(b.wrong.length === 0, `every search finds its event and no decoy (${KEYWORD_CASES.length - b.wrong.length}/${KEYWORD_CASES.length})`, b.wrong);

    console.log(`\n=== 2. Ask AI, the model's own query: ${KEYWORD_CASES.length} searches ===`);
    const a = await run(T_AI, idsA);
    const aiRan = a.origins.get("ai") ?? 0;
    ok(aiRan === KEYWORD_CASES.length, `the model's query ran for every search (${aiRan}/${KEYWORD_CASES.length}; ${JSON.stringify(Object.fromEntries(a.origins))})`);
    ok(a.wrong.length === 0, `and found its event and no decoy (${KEYWORD_CASES.length - a.wrong.length}/${KEYWORD_CASES.length})`, a.wrong);
    ok(KEYWORD_CASES.every((c) => calls.get(c.q)), "the model was asked every question");

    console.log("\n=== 3. the model is shown the verified examples closest to its question ===");
    {
      const sys = systemFor.get("powershell downloadstring") ?? "";
      const block = sys.split("Verified translations of similar questions")[1] ?? "";
      ok(block.includes("# powershell downloadstring\npowershell \"downloadstring\" last 24h"), "the prompt carries the checked translation of the same question");
      ok((block.match(/^# /gm) ?? []).length <= 5, "and no more than five examples");
      const { buildExamples, renderModule } = await import("../tools/nl-training-set");
      const { readFileSync } = await import("node:fs");
      const { examples, rejected } = await buildExamples();
      ok(rejected.length === 0, `every example passes its checks (${rejected.length} do not)`, rejected);
      ok(readFileSync(new URL("../server/nlVerifiedExamples.generated.ts", import.meta.url), "utf8") === renderModule(examples),
        `server/nlVerifiedExamples.generated.ts is current (${examples.length} examples) — else run npx tsx tools/nl-training-set.ts --write`);
    }
  } finally {
    await pool.query(`DELETE FROM exql_learned_queries WHERE tenant_id = ANY($1)`, [[T_BUILTIN, T_AI]]).catch(() => undefined);
    await pool.query(`DELETE FROM ai_models WHERE tenant_id = $1`, [T_AI]).catch(() => undefined);
    for (const t of [T_BUILTIN, T_AI]) await purgeTenant(pool as any, t).catch(() => undefined);
    await pool.end().catch(() => undefined);
    server.close();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
